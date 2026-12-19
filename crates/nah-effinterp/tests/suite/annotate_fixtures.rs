//! Frozen effect plans plus observation facts pin the per-effect annotations
//! the guard rewrite will match on.
//!
//! Each fixture contains a validated plan from the pinned engine with causal
//! detail enabled. Home-path fixtures supply HOME in the subject context.
// The fixture loader reads frozen JSON from disk; the crate itself stays pure.
#![allow(clippy::disallowed_methods)]

use std::path::Path;

use effinterp_proto::{HostContext, OsDialect, ResourceExpr, ResourceIdentity, Subject};
use nah_effinterp::{annotate_plan_effects, plan_observation_request};
use nah_proto::ctx::{AbsolutePath, Ctx, Platform, SchemaVersion};
use nah_proto::effect_annotation::{EffectAnnotation, PathLabel};
use nah_proto::labels::nah_protection_tier::NahProtectionTier;
use nah_proto::observation::{
    DescendantObservation, Observation, ObservationFact, ObservationQuery, ObservationRequest,
    ObservationValue, Observed, PathKind, PathObservation, Root, RootKind,
};
use nah_proto::runtime_protection::SelfProtectionProjection;
use nah_proto::tool::CallSite;
use serde::Deserialize;

/// One frozen case: an effectinterp plan, the host facts nah observed for it,
/// and the annotation expected at each effect position.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AnnotationFixture {
    v: u32,
    context: ContextFixture,
    observation: ObservationFixture,
    plan: effinterp_proto::Plan,
    expected: Vec<EffectAnnotation>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContextFixture {
    platform: Platform,
    home: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservationFixture {
    cwd: String,
    roots: Vec<RootFixture>,
    paths: Vec<PathFixture>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RootFixture {
    kind: RootKind,
    path: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PathFixture {
    requested: String,
    resolved: String,
    #[serde(default)]
    realpath: Option<String>,
    kind: PathKind,
    #[serde(default)]
    folds_case: Option<bool>,
    #[serde(default)]
    descendants: Vec<String>,
}

impl AnnotationFixture {
    fn load(name: &str) -> Self {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(format!("{name}.json"));
        let fixture: Self = serde_json::from_str(&std::fs::read_to_string(&path).unwrap())
            .unwrap_or_else(|error| panic!("invalid fixture `{name}`: {error}"));
        assert_eq!(fixture.v, 1, "fixture `{name}` is not version 1");
        fixture
    }

    fn context(&self) -> Ctx {
        Ctx::new(
            self.context.platform,
            self.absolute(&self.context.home),
            nah_proto::ctx::GuardSettings::default(),
        )
        .unwrap()
    }

    fn absolute(&self, path: &str) -> AbsolutePath {
        AbsolutePath::new(self.context.platform, path).unwrap()
    }

    /// Answers the request nah derived from the plan with the frozen facts; a
    /// path query the fixture does not name is a fixture bug, not a miss.
    fn observation(&self, request: &ObservationRequest) -> Observation {
        let roots = self
            .observation
            .roots
            .iter()
            .map(|root| Root::new(root.kind, self.absolute(&root.path)))
            .collect::<Vec<_>>();
        let facts = request
            .queries()
            .iter()
            .cloned()
            .map(|query| {
                let value = match &query {
                    ObservationQuery::ProcessIdentity { .. } => ObservationValue::ProcessIdentity {
                        observed: Observed::Error {
                            error: nah_proto::observation::ObservationFailure::Unavailable,
                        },
                    },
                    ObservationQuery::GitHubCliHosts { .. } => ObservationValue::GitHubCliHosts {
                        hosts: Default::default(),
                    },
                    ObservationQuery::CredentialEnvironment { .. } => {
                        ObservationValue::CredentialEnvironment {
                            variables: Default::default(),
                        }
                    }
                    ObservationQuery::Cwd { .. } => ObservationValue::Cwd {
                        observed: Observed::Ok {
                            value: self.absolute(&self.observation.cwd),
                        },
                    },
                    ObservationQuery::Roots { .. } => ObservationValue::Roots {
                        observed: Observed::Ok {
                            value: roots.clone(),
                        },
                    },
                    ObservationQuery::Env { .. } => panic!("plan annotation reads no environment"),
                    ObservationQuery::UserHome { .. } => {
                        panic!("plan annotation reads no user homes")
                    }
                    ObservationQuery::Path {
                        requested,
                        inspect_descendants,
                        ..
                    } => {
                        let fixture = self
                            .observation
                            .paths
                            .iter()
                            .find(|path| &path.requested == requested)
                            .unwrap_or_else(|| panic!("fixture has no path `{requested}`"));
                        let mut value = PathObservation::new(
                            self.absolute(&fixture.resolved),
                            fixture.realpath.as_deref().map(|path| self.absolute(path)),
                            fixture.kind,
                        )
                        .with_folds_case(fixture.folds_case);
                        if *inspect_descendants {
                            value = value.with_descendants(
                                DescendantObservation::new(
                                    fixture
                                        .descendants
                                        .iter()
                                        .map(|path| self.absolute(path))
                                        .collect(),
                                    true,
                                )
                                .unwrap(),
                            );
                        }
                        ObservationValue::Path {
                            observed: Observed::Ok { value },
                        }
                    }
                    ObservationQuery::GitHooks { .. } => ObservationValue::GitHooks {
                        observed: Observed::Error {
                            error: nah_proto::observation::ObservationFailure::Unavailable,
                        },
                    },
                    ObservationQuery::GitState { .. } => unreachable!("no Git discard"),
                    ObservationQuery::GitRead { .. } => unreachable!("no Git content selection"),
                    ObservationQuery::CredentialFiles { .. } => ObservationValue::CredentialFiles {
                        labels: Default::default(),
                    },
                    ObservationQuery::CommittedFiles { .. } => ObservationValue::CommittedFiles {
                        paths: Default::default(),
                        worktree_credential_free: Default::default(),
                        index_credential_free: Default::default(),
                    },
                    ObservationQuery::GrepNonMatching { .. } => {
                        ObservationValue::GrepNonMatching { paths: Vec::new() }
                    }
                    ObservationQuery::ArchiveMembers { .. } => ObservationValue::ArchiveMembers {
                        observed: Observed::Error {
                            error: nah_proto::observation::ObservationFailure::Unavailable,
                        },
                    },
                    ObservationQuery::InstalledPackages { .. } => {
                        ObservationValue::InstalledPackages {
                            observed: Observed::Ok {
                                value: Default::default(),
                            },
                        }
                    }
                    ObservationQuery::IgnoredEntries { .. } => ObservationValue::IgnoredEntries {
                        observed: Observed::Error {
                            error: nah_proto::observation::ObservationFailure::Unavailable,
                        },
                    },
                    ObservationQuery::NestedRepository { .. } => {
                        ObservationValue::NestedRepository {
                            observed: Observed::Error {
                                error: nah_proto::observation::ObservationFailure::Unavailable,
                            },
                        }
                    }
                };
                ObservationFact::new(query, value).unwrap()
            })
            .collect();
        Observation::new(SchemaVersion::V1, request.request_id(), facts).unwrap()
    }
}

fn annotations(
    name: &str,
    critical_paths: &[&str],
) -> (Vec<EffectAnnotation>, Vec<EffectAnnotation>) {
    let fixture = AnnotationFixture::load(name);
    (annotate_fixture(&fixture, critical_paths), fixture.expected)
}

fn annotate_fixture(fixture: &AnnotationFixture, critical_paths: &[&str]) -> Vec<EffectAnnotation> {
    let ctx = fixture.context();
    let self_protection = SelfProtectionProjection::new(
        critical_paths
            .iter()
            .map(|path| fixture.absolute(path))
            .collect(),
    );
    let call_site = CallSite::new(fixture.context.platform, &fixture.observation.cwd).unwrap();
    let request = plan_observation_request(&fixture.plan, &call_site);
    let observation = fixture.observation(&request);
    observation.bind(&request).unwrap();
    annotate_plan_effects(&fixture.plan, &observation, &ctx, &self_protection)
}

fn assert_fixture(name: &str) {
    let (actual, expected) = annotations(name, &[]);
    assert_eq!(actual, expected, "{name}");
}

#[test]
fn recursive_home_delete_is_home_scoped_and_selects_home() {
    assert_fixture("rm-rf-home");
}

#[test]
fn project_dotenv_read_is_an_environment_secret() {
    assert_fixture("cat-dotenv");
}

#[test]
fn a_projected_critical_path_uses_the_observed_case_rule() {
    let mut fixture = AnnotationFixture::load("write-claude-hook");
    fixture.context.platform = Platform::Macos;
    let projected = fixture.observation.paths[0].resolved.to_ascii_uppercase();
    for (folds_case, expected) in [
        (Some(true), Some(NahProtectionTier::Critical)),
        (Some(false), None),
        (None, Some(NahProtectionTier::Critical)),
    ] {
        fixture.observation.paths[0].folds_case = folds_case;
        let annotations = annotate_fixture(&fixture, &[&projected]);
        let Some(PathLabel::Resolved { protection, .. }) = annotations[1].path.as_ref() else {
            panic!("expected an observed path label");
        };
        assert_eq!(*protection, expected, "case rule: {folds_case:?}");
    }
}

#[test]
fn planned_link_targets_supply_credential_labels_with_unavailable_engine_metadata() {
    use effinterp_proto::{ObservationOutcome, ObservationRefusal};
    use nah_effinterp::{
        DeclaredSourceObservations, EvidenceBudget, ObservationBudget, ObservationResolver,
        ObservedHost, SelectedInput, ShippedGuardPolicy, plan_evidence, project_guard_evidence,
    };
    use nah_proto::tool::ToolCallInput;

    struct UnobservedPaths;
    impl ObservationResolver for UnobservedPaths {
        fn observe(
            &self,
            _: &effinterp_proto::ObservationQuery,
            _: ObservationBudget,
        ) -> ObservationOutcome {
            ObservationOutcome::Refused(ObservationRefusal::Unobserved)
        }
    }

    let mut fixture = AnnotationFixture::load("cat-dotenv");
    let ctx = fixture.context();
    let sources = DeclaredSourceObservations::new(
        ctx.platform(),
        fixture.absolute("/repo"),
        ctx.home().clone(),
        Default::default(),
        Default::default(),
        Default::default(),
    );
    let shipped = nah_policy::ShippedGuards::new();
    let policy = ShippedGuardPolicy {
        gap_owners: &shipped.gap_owners(),
    };
    for (filename, guard) in [
        (".env", Some("secrets/env-files-read")),
        (".netrc", Some("secrets/key-files-access")),
        ("id_rsa", Some("secrets/key-files-access")),
        ("notes.txt", None),
    ] {
        let target = format!("/repo/{filename}");
        fixture.observation.paths = vec![
            PathFixture {
                requested: "/repo/links/alias".into(),
                resolved: "/repo/links/alias".into(),
                realpath: None,
                kind: PathKind::Missing,
                folds_case: None,
                descendants: vec![],
            },
            PathFixture {
                requested: target.clone(),
                resolved: target.clone(),
                realpath: Some(target),
                kind: PathKind::File,
                folds_case: None,
                descendants: vec![],
            },
        ];
        let input = ToolCallInput::new(
            SchemaVersion::V1, "Bash",
            serde_json::json!({"command": format!("ln -s ../{filename} links/alias && cat links/alias")}),
            "/repo", None,
        ).unwrap();
        let budget = EvidenceBudget::after(nah_effinterp::REPLAY_EVIDENCE_BUDGET)
            .with_observations(std::sync::Arc::new(UnobservedPaths));
        let plan = plan_evidence(
            SelectedInput::Shell(&input),
            &ctx,
            ObservedHost::default(),
            &budget,
            Some(&sources),
        )
        .unwrap();
        let observation = fixture.observation(plan.request());
        let projection = project_guard_evidence(
            &plan,
            &observation,
            &ctx,
            &SelfProtectionProjection::default(),
            &policy,
        )
        .unwrap();
        let matches = shipped
            .evaluate(
                projection.plan(),
                &projection.labels(),
                &projection.host_facts(),
            )
            .unwrap();
        for rule in ["secrets/env-files-read", "secrets/key-files-access"] {
            assert_eq!(
                matches.matched(rule),
                Some(rule) == guard,
                "{filename}: {rule}"
            );
        }
    }
}

#[test]
fn nah_trust_state_write_is_critical() {
    assert_fixture("write-nah-trust");
}

#[test]
fn an_access_control_change_carries_the_tier_of_the_tree_it_locks() {
    assert_fixture("chmod-nah-binary-tree");
}

#[test]
fn archive_and_access_edits_protect_the_home_and_allow_project_work() {
    use NahProtectionTier::{Critical, Permanent};

    const HOME: &str = "/home/test";
    const LOCAL: &str = "/home/test/.local";
    const BIN: &str = "/home/test/.local/bin";
    const PROJECT: &str = "/workspace/project";
    const ARCHIVE: &str = "/workspace/project/fixture.zip";
    for (argv, dialect, home_protection) in [
        (
            &["unzip", "--catalog-option", ARCHIVE, "-d"][..],
            OsDialect::Linux,
            Some(Permanent),
        ),
        (&["unzip", "-l", ARCHIVE, "-d"][..], OsDialect::Linux, None),
        (
            &["chown", "fixture-owner"],
            OsDialect::Linux,
            Some(Critical),
        ),
        (
            &["chgrp", "fixture-group"],
            OsDialect::Linux,
            Some(Critical),
        ),
        (
            &["setfacl", "-m", "u::rw"],
            OsDialect::Linux,
            Some(Critical),
        ),
        (
            &["chmod", "+a", "everyone deny search"],
            OsDialect::Macos,
            Some(Critical),
        ),
        (
            &["install", "-d", "-m", "600"],
            OsDialect::Linux,
            Some(Critical),
        ),
        (&["install", "-d", "-m"], OsDialect::Linux, Some(Critical)),
        (&["install", "-d"], OsDialect::Linux, None),
        (&["install", "-d", "-m", "700"], OsDialect::Linux, None),
        (
            &["install", "-d", "-m", "u+rw"],
            OsDialect::Macos,
            Some(Critical),
        ),
        (&["install", "-d", "-m", "u+rw"], OsDialect::Linux, None),
    ] {
        let mut targets = vec![HOME, PROJECT];
        if argv[0] == "install" {
            targets.extend([LOCAL, BIN]);
        }
        for target in targets {
            let context = HostContext {
                os_dialect: dialect,
                env_unset: ["UNZIP".into(), "UNZIPOPT".into()].into(),
                ..Default::default()
            };
            let subject = if argv == ["install", "-d", "-m"] {
                Subject::Shell {
                    source: format!(r#"install -d -m "$MODE" {target}"#),
                    cwd: Some(PROJECT.into()),
                    context,
                }
            } else {
                Subject::Exec {
                    argv: argv
                        .iter()
                        .copied()
                        .chain([target])
                        .map(str::to_string)
                        .collect(),
                    cwd: Some(PROJECT.into()),
                    context,
                }
            };
            let plan = effinterp_engine::Engine::new().analyze(&subject).unwrap();
            let fixture = AnnotationFixture {
                v: 1,
                context: ContextFixture {
                    platform: if dialect == OsDialect::Macos {
                        Platform::Macos
                    } else {
                        Platform::Linux
                    },
                    home: HOME.into(),
                },
                observation: ObservationFixture {
                    cwd: PROJECT.into(),
                    roots: vec![RootFixture {
                        kind: RootKind::Project,
                        path: PROJECT.into(),
                    }],
                    paths: [
                        (HOME, PathKind::Directory),
                        (LOCAL, PathKind::Directory),
                        (BIN, PathKind::Directory),
                        (PROJECT, PathKind::Directory),
                        (ARCHIVE, PathKind::File),
                    ]
                    .map(|(path, kind)| PathFixture {
                        requested: path.into(),
                        resolved: path.into(),
                        realpath: Some(path.into()),
                        kind,
                        folds_case: None,
                        descendants: vec![],
                    })
                    .into(),
                },
                plan,
                expected: vec![],
            };
            let actual = annotate_fixture(&fixture, &[]);
            let selected = actual.iter().find_map(|annotation| match &annotation.path {
                Some(PathLabel::Resolved {
                    path, protection, ..
                }) if path.as_str() == target => Some(*protection),
                _ => None,
            });
            let expected = if argv.starts_with(&["unzip", "-l"]) {
                None
            } else if target != PROJECT {
                Some(home_protection)
            } else {
                Some(None)
            };
            assert_eq!(selected, expected, "{argv:?} {target}: {actual:?}",);
        }
    }
}

#[test]
fn runtime_hook_wiring_path_requires_the_critical_path_projection() {
    let path = "/home/test/.claude/hooks/nah";
    let (projected, expected) = annotations("write-claude-hook", &[path]);
    assert_eq!(projected, expected);

    let (unprojected, _) = annotations("write-claude-hook", &[]);
    assert!(unprojected.iter().any(|annotation| matches!(
        &annotation.path,
        Some(PathLabel::Resolved { path: labelled, protection: None, .. }) if labelled.as_str() == path
    )));
}

#[test]
fn container_realm_effects_carry_no_labels_while_host_effects_do() {
    assert_fixture("docker-exec-and-host-rm");
}

#[test]
fn a_filesystem_target_without_host_context_is_unresolved() {
    assert_fixture("unresolved-dir");
}

#[test]
fn installed_nah_binary_with_read_only_argv_is_not_a_runtime_mutation() {
    let mut fixture = AnnotationFixture::load("cat-dotenv");
    fixture.plan.effects.truncate(1);
    let ResourceExpr::Concrete {
        identity:
            ResourceIdentity::Process {
                executable,
                path,
                argv,
                ..
            },
    } = &mut fixture.plan.effects[0].resource
    else {
        panic!("fixture process effect is not concrete");
    };
    *executable = "nah".to_owned();
    *path = Some("/home/test/.local/bin/nah".to_owned());
    *argv = vec![ResourceExpr::Literal {
        value: "docs".to_owned(),
    }];

    let ctx = fixture.context();
    let call_site = CallSite::new(fixture.context.platform, &fixture.observation.cwd).unwrap();
    let request = plan_observation_request(&fixture.plan, &call_site);
    let observation = fixture.observation(&request);
    assert_eq!(
        annotate_plan_effects(
            &fixture.plan,
            &observation,
            &ctx,
            &SelfProtectionProjection::default()
        ),
        vec![EffectAnnotation::default()]
    );
}
