use effinterp_engine::{
    Engine, SourceRefusal, SourceRequest, SourceResolver, SourceResponse, UnavailableReason,
};
use effinterp_proto::{
    ArtifactEcosystem, ArtifactReference, BoundaryReason, Plan, ResourceExpr, ResourceIdentity,
    Subject, validate_plan,
};

struct Manifest(&'static str);
impl SourceResolver for Manifest {
    fn source_mutation_disjoint(
        &self,
        _: &effinterp_proto::ResourceExpr,
        _: effinterp_engine::SourceRequest<'_>,
    ) -> bool {
        true
    }

    fn siblings(&self, _: &str) -> Option<Vec<String>> {
        None
    }
    fn resolve(&self, request: SourceRequest<'_>) -> SourceResponse {
        if request.path.ends_with("package.json") {
            SourceResponse::Source(self.0.as_bytes().to_vec())
        } else {
            SourceResponse::Refused(SourceRefusal::Unavailable(UnavailableReason::Missing))
        }
    }
}
const PACKAGE: &str = r#"{"name":"@acme/api","version":"1.2.3","publishConfig":{"registry":"https://registry.example","@acme:registry":"https://registry.example"},"scripts":{"prepack":"touch hook-output","prepare":"touch prepared.txt"}}"#;
fn analyze(source: &str, manifest: Option<&'static str>) -> Plan {
    let engine = if let Some(manifest) = manifest {
        Engine::new().with_resolver(Box::new(Manifest(manifest)))
    } else {
        Engine::new()
    };
    analyze_with_engine(&engine, source)
}

fn analyze_with_engine(engine: &Engine, source: &str) -> Plan {
    let plan = engine
        .analyze(&Subject::Shell {
            source: source.into(),
            cwd: Some("/w".into()),
            context: Default::default(),
        })
        .unwrap_or_else(|error| panic!("{source}: {error:?}"));
    validate_plan(&plan).unwrap_or_else(|e| panic!("invalid {source}: {e:?}"));
    plan
}
fn artifacts(plan: &Plan) -> Vec<(&str, &ResourceIdentity)> {
    plan.effects
        .iter()
        .filter_map(|e| match &e.resource {
            ResourceExpr::Concrete {
                identity: identity @ ResourceIdentity::Artifact { .. },
            } => Some((e.operation.as_str(), identity)),
            _ => None,
        })
        .collect()
}
fn lit(value: &str) -> ResourceExpr {
    ResourceExpr::Literal {
        value: value.into(),
    }
}

#[test]
fn chocolatey_push_distinguishes_option_values_from_preview_switches() {
    let publishes = |plan: &Plan| {
        plan.effects
            .iter()
            .any(|effect| effect.operation.as_str() == "artifact.publish_request")
    };
    let plan = analyze("choco --log-file fixture.log push fixture.nupkg", None);
    assert!(publishes(&plan));

    let plan = analyze("choco push fixture.nupkg --fixture-option --what-if", None);
    assert!(publishes(&plan));
    assert!(
        plan.boundaries
            .iter()
            .any(|boundary| boundary.reason == BoundaryReason::UNRECOGNIZED_ARGUMENTS)
    );

    let preview = analyze(
        "choco push fixture.nupkg --log-file fixture.log --what-if",
        None,
    );
    assert!(!publishes(&preview));
}

#[test]
fn literal_package_publication_has_typed_requests_and_keeps_recognized_operands() {
    let archive = analyze("npm publish package.tgz", Some(PACKAGE));
    assert!(archive.effects.iter().any(|effect| {
        effect.operation.as_str() == "artifact.publish"
            && matches!(&effect.resource, ResourceExpr::Concrete {
                identity: ResourceIdentity::Artifact { name, .. }
            } if matches!(name.as_ref(), ResourceExpr::Unresolved { .. }))
    }));
    assert!(!archive.effects.iter().any(|effect| {
        effect.operation.as_str() == "filesystem.read"
            && matches!(&effect.resource, ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path }
            } if path.ends_with("package.json"))
    }));
    let tarball = archive
        .effects
        .iter()
        .find(|effect| effect.operation.as_str() == "filesystem.read")
        .expect("npm should read the selected tarball");
    assert_eq!(
        tarball.attributes.get("access_purpose"),
        Some(&effinterp_proto::AttrValue::String("program_input".into()))
    );
    assert_eq!(
        tarball.attributes.get("disclosure"),
        Some(&effinterp_proto::AttrValue::String("contents".into()))
    );
    assert!(archive.effects.iter().any(|effect| {
        effect.operation.as_str() == "network.upload"
            && effect.attributes.get("disclosure")
                == Some(&effinterp_proto::AttrValue::String("contents".into()))
    }));
    assert!(
        !archive
            .boundaries
            .iter()
            .any(|boundary| boundary.reason == effinterp_proto::BoundaryReason::PACKAGE_SCRIPTS)
    );
    let plan = analyze("gem push pkg.gem", None);
    assert!(plan.boundaries.iter().any(|boundary| {
        boundary.class == effinterp_proto::BoundaryClass::Unmodeled
            && boundary.reason == effinterp_proto::BoundaryReason::ENVIRONMENT_CONFIGURATION
    }));
    assert!(
        archive
            .boundaries
            .iter()
            .any(|boundary| { boundary.reason == effinterp_proto::BoundaryReason::MODEL_COVERAGE })
    );
    let build = analyze("poetry publish --build --repository pypi", None);
    assert!(build.boundaries.iter().any(|boundary| {
        boundary.class == effinterp_proto::BoundaryClass::Unmodeled
            && boundary.reason == effinterp_proto::BoundaryReason::PACKAGE_SCRIPTS
    }));
    assert!(
        build
            .boundaries
            .iter()
            .any(|boundary| { boundary.domains.iter().any(|domain| domain.0 == "process") })
    );
    let request = plan
        .effects
        .iter()
        .find(|effect| effect.operation.as_str() == "artifact.publish_request")
        .expect("gem push should produce a publication request");
    assert!(matches!(request.resource, ResourceExpr::Unresolved { .. }));
    assert_eq!(request.modality, effinterp_proto::Modality::MustOnSuccess);
    assert!(plan.effects.iter().any(|effect| {
        effect.operation.as_str() == "artifact.publish"
            && effect.modality == effinterp_proto::Modality::May
    }));
    assert_eq!(
        request.attributes.get("active"),
        Some(&effinterp_proto::AttrValue::Bool(true))
    );
    assert_eq!(
        request.attributes.get("dry_run"),
        Some(&effinterp_proto::AttrValue::Bool(false))
    );
    for command in [
        "npm publish package.tgz --tag next --access public --registry http://localhost:4873 --otp 123456",
        "npm publish --no-dry-run",
        "pnpm publish package.tgz --tag latest",
        "yarn npm publish --access public --tag next",
        "bun publish package.tgz --access public",
        "/usr/bin/npm publish --no-dry-run",
        "/usr/bin/bun publish package.tgz --access public",
        "/usr/bin/uv publish --index pypi --check-url https://pypi.org/simple",
        "gem push pkg.gem --host https://rubygems.org --otp 123456",
        "python -m twine upload dist/pkg.whl",
        "poetry publish --build --repository pypi",
        "hatch publish dist/* --repo main",
        "flit publish --repository pypi",
        "pnpm dlx npm publish --tag next",
        "twine upload -r testpypi --skip-existing --non-interactive dist/*",
        "twine upload --attestations --sign --identity me@example.com --cert ca.pem dist/pkg.whl",
        "uv publish --index pypi --check-url https://pypi.org/simple",
        "uv publish --trusted-publishing always --no-attestations --offline dist/pkg.whl",
        "hatch publish -r main -n --initialize-auth -o foo=bar dist/pkg.whl",
        "hatch publish --publisher index --yes",
        "hatch --data-dir --help publish",
        "hatch publish --repo -h",
        "cargo --future +stable publish -pfixture --index=https://example.invalid/index",
        "cargo --future workspaces publish patch --registry fixture",
        "cargo publish -vpnh",
        "cargo publish -n=false",
        "uv --directory ./project --future publish ./dist/fixture.whl",
        "poetry publish --future --repository fixture",
        "dotnet --future nuget push -s:https://example.invalid/index ./fixture.nupkg",
        "nuget --future push ./fixture.nupkg -source https://example.invalid/index",
        "nuget push ./fixture.nupkg -Help --future -Help-",
        "flit --ini-file=./pyproject.toml --future publish --format wheel",
        "hatch publish --dry-run",
        "twine upload --dry-run ./dist/fixture.whl",
        "python -m twine --future upload ./dist/fixture.whl",
        "python -m flit publish --future",
        "python -m poetry publish --future",
        "python -m hatch publish ./dist/fixture.whl --future",
        "python -m uv publish ./dist/fixture.whl --future",
        "poetry publish --repository",
        "hatch publish --repo",
        "flit publish --repository",
        // An option npm's reading does not understand keeps the request.
        "npm publish --access",
    ] {
        let plan = analyze(command, None);
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.as_str() == "artifact.publish"),
            "{command}"
        );
    }
    for command in [
        "pnpm publish package.tgz --tag",
        "yarn npm publish --registry https://registry.example",
        "yarn npm publish package.tgz",
        "bun publish package.tgz --access",
        "gem push pkg.gem --otp",
        "python -m twine check dist/pkg.whl",
        "pnpm dlx --package npm publish",
        "npm publish package.tgz --dry-run",
        "pnpm publish package.tgz --dry-run",
        "pnpm --dry-run publish package.tgz",
        "pnpm --dry-run true publish package.tgz",
        "pnpm --unknown --dry-run publish package.tgz",
        "yarn npm publish --dry-run",
        "bun publish package.tgz --dry-run",
        "cargo --future publish --dry-run",
        "cargo --future ws publish --dry-run",
        "cargo --future help publish",
        "cargo --future search publish",
        "cargo -vh publish",
        "cargo publish -vh",
        "cargo publish --registry --help",
        "poetry publish --future --dry-run",
        "uv publish --future --dry-run",
        "flit -V publish --future",
        "dotnet nuget --future push -h",
        "nuget push ./fixture.nupkg --future -Help",
        "nuget push -Sour ./fixture-feed",
        "nuget push -sR ./fixture-feed",
        "hatch -h publish",
        "hatch publish -h",
        "python3 -m hatch publish --future -h",
        "hatch publish --repo -h --help",
        "python -m twine upload --future -h",
        "twine --future check ./dist/fixture.whl",
        "twine upload --future --repository ./dist/fixture.whl",
        // Only a bare or standard program directory path establishes the tool.
        "/opt/tools/npm publish --no-dry-run",
        "./bun publish package.tgz --access public",
        "/home/user/bin/uv publish --index pypi --check-url https://pypi.org/simple",
    ] {
        let plan = analyze(command, None);
        assert!(
            !plan
                .effects
                .iter()
                .any(|effect| effect.operation.as_str() == "artifact.publish"),
            "{command}"
        );
    }
    let invalid = analyze("gem push --unknown pkg.gem", None);
    assert!(
        invalid
            .effects
            .iter()
            .any(|effect| effect.operation.as_str() == "artifact.publish")
    );
    assert!(
        invalid
            .boundaries
            .iter()
            .any(|boundary| boundary.reason
                == effinterp_proto::BoundaryReason::UNRECOGNIZED_ARGUMENTS)
    );
    // `--help` aborts the publication, but it does not make a malformed
    // option list understood: the clients reject the invocation instead.
    let help_after_missing_value = analyze("cargo publish --registry --help", None);
    assert!(
        help_after_missing_value
            .boundaries
            .iter()
            .any(|boundary| boundary.reason
                == effinterp_proto::BoundaryReason::UNRECOGNIZED_ARGUMENTS)
    );
    assert!(
        analyze("twine upload --help", None)
            .boundaries
            .iter()
            .all(|boundary| boundary.reason
                != effinterp_proto::BoundaryReason::UNRECOGNIZED_ARGUMENTS)
    );
    for command in [
        "pnpm publish -h",
        "pnpm publish --help --unknown",
        "pnpm publish --version",
        "bun publish -h",
        "yarn npm publish -h",
        "yarn npm publish --help=0",
        "npm -Z publish --help",
        "npm -Z exec --help -- fixture-bin",
    ] {
        assert!(
            analyze(command, None).effects.iter().all(|effect| {
                !matches!(
                    effect.operation.as_str(),
                    "artifact.publish" | "network.download" | "network.upload"
                )
            }),
            "{command}"
        );
    }
    for command in [
        "pnpm --dry-run --dry-run=false publish",
        "pnpm --dry-run publish --no-dry-run",
        "pnpm publish --dry-run --dry-run false",
        "pnpm publish --help --no-help",
        "pnpm publish -h false",
        "pnpm publish --help --No-help",
        "pnpm --dry-run --No-dry-run publish",
    ] {
        assert!(
            analyze(command, None)
                .effects
                .iter()
                .any(|effect| { effect.operation.as_str() == "artifact.publish_request" }),
            "{command}"
        );
    }
    let dry = analyze("uv publish --dry-run dist/pkg.whl", None);
    assert!(
        !dry.effects
            .iter()
            .any(|effect| effect.operation.as_str() == "artifact.publish")
    );
    for command in [
        "cargo publish -n",
        "cargo publish -vn",
        "cargo --color --offline publish --dry-run",
    ] {
        let plan = analyze(command, None);
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.as_str() == "network.request"),
            "{command}"
        );
        assert!(
            plan.effects.iter().all(|effect| !matches!(
                effect.operation.as_str(),
                "artifact.publish_request" | "artifact.publish" | "network.upload"
            )),
            "{command}"
        );
    }
    for command in [
        "cargo publish junk",
        "poetry publish junk",
        "flit publish junk",
        "gem yank example",
        "gem -v push pkg.gem",
    ] {
        let plan = analyze(command, None);
        assert!(
            !plan.effects.iter().any(|effect| {
                matches!(
                    effect.operation.as_str(),
                    "artifact.publish_request" | "artifact.yank_request"
                )
            }),
            "{command} must not be an exact package request"
        );
    }
    let yank = analyze("gem yank example -v 1.2.3", None);
    let yank = yank
        .effects
        .iter()
        .find(|effect| effect.operation.as_str() == "artifact.yank_request")
        .expect("gem yank with a version should be typed");
    assert_eq!(
        yank.attributes.get("package"),
        Some(&effinterp_proto::AttrValue::String("example".into()))
    );
    assert_eq!(
        yank.attributes.get("scope"),
        Some(&effinterp_proto::AttrValue::String("version".into()))
    );
    assert_eq!(
        yank.attributes.get("version"),
        Some(&effinterp_proto::AttrValue::String("1.2.3".into()))
    );
    let yank_equals = analyze(
        "gem yank example -v 1.0.0 --version=1.2.4 --platform ruby --otp 123456 --host https://rubygems.org",
        None,
    );
    assert!(
        yank_equals
            .effects
            .iter()
            .any(|effect| effect.operation.as_str() == "artifact.delete")
    );
    assert!(
        yank_equals
            .effects
            .iter()
            .any(
                |effect| effect.operation.as_str() == "artifact.yank_request"
                    && effect.attributes.get("version")
                        == Some(&effinterp_proto::AttrValue::String("1.2.4".into()))
            )
    );
    for effect in yank_equals
        .effects
        .iter()
        .filter(|effect| effect.operation.domain() == "artifact")
    {
        assert_eq!(
            effect.attributes.get("registry"),
            Some(&effinterp_proto::AttrValue::String(
                "https://rubygems.org".into()
            ))
        );
        assert_eq!(
            effect.attributes.get("platform"),
            Some(&effinterp_proto::AttrValue::String("ruby".into()))
        );
    }
    for (command, key, value) in [
        (
            "twine upload -r first --repository last dist/pkg.whl",
            "registry_name",
            "last",
        ),
        (
            "twine upload --repository first -r last dist/pkg.whl",
            "registry_name",
            "last",
        ),
        (
            "nuget push renamed.nupkg -Source private-feed",
            "registry_name",
            "private-feed",
        ),
        (
            "nuget push renamed.nupkg -sOuR private-feed",
            "registry_name",
            "private-feed",
        ),
        ("hatch publish --repo -staging", "registry_name", "-staging"),
        ("hatch publish --repo=-staging", "registry_name", "-staging"),
        (
            "cargo publish --registry private",
            "registry_name",
            "private",
        ),
        (
            "gem push renamed.gem --host https://gems.example",
            "registry",
            "https://gems.example",
        ),
        (
            "dotnet nuget push renamed.nupkg --source https://nuget.example/index.json",
            "registry",
            "https://nuget.example/index.json",
        ),
    ] {
        let plan = analyze(command, None);
        let request = plan
            .effects
            .iter()
            .find(|e| e.operation.as_str() == "artifact.publish_request")
            .unwrap();
        assert_eq!(
            request.attributes.get(key),
            Some(&effinterp_proto::AttrValue::String(value.into()))
        );
        assert!(!request.attributes.contains_key("package"));
        assert!(!request.attributes.contains_key("version"));
    }
    assert!(
        analyze("uv publish", None)
            .effects
            .iter()
            .any(|effect| effect.operation.as_str() == "artifact.publish_request")
    );
    // A package.json that supplies the identity must not weaken the request.
    for (command, operation, manifest) in [
        (
            "npm publish --ignore-scripts",
            "artifact.publish_request",
            None,
        ),
        (
            "npm unpublish @acme/api@1.2.3 --ignore-scripts",
            "artifact.remove_request",
            None,
        ),
        ("gem push pkg.gem", "artifact.publish_request", None),
        ("npm publish", "artifact.publish_request", Some(PACKAGE)),
        (
            "npm unpublish @acme/api@1.2.3",
            "artifact.remove_request",
            Some(PACKAGE),
        ),
        ("pnpm publish", "artifact.publish_request", Some(PACKAGE)),
    ] {
        let plan = analyze(command, manifest);
        let request = plan
            .effects
            .iter()
            .find(|effect| effect.operation.as_str() == operation)
            .unwrap_or_else(|| panic!("{command} must retain its request"));
        assert_eq!(
            request.request_assurance,
            effinterp_proto::RequestAssurance::Exact,
            "{command}"
        );
    }
    let yank = analyze("gem yank pkg* -v 1.2.3", None);
    let yank = yank
        .effects
        .iter()
        .find(|effect| effect.operation.as_str() == "artifact.yank_request")
        .expect("pattern yank keeps the requested action");
    assert_eq!(
        yank.request_assurance,
        effinterp_proto::RequestAssurance::Conservative
    );
    let pattern = analyze("twine upload dist/*.whl", None);
    let pattern_request = pattern
        .effects
        .iter()
        .find(|effect| effect.operation.as_str() == "artifact.publish_request")
        .expect("pattern publication keeps the requested action");
    assert_eq!(
        pattern_request.request_assurance,
        effinterp_proto::RequestAssurance::Exact
    );
    assert_eq!(
        pattern_request.attributes.get("selection"),
        Some(&effinterp_proto::AttrValue::String("pattern".into()))
    );
}
fn assert_target(
    plan: &Plan,
    op: &str,
    ecosystem: ArtifactEcosystem,
    endpoint: &str,
    name: &str,
    reference: ArtifactReference,
) {
    assert!(
        artifacts(plan)
            .iter()
            .any(|(operation, identity)| *operation == op
                && **identity
                    == ResourceIdentity::Artifact {
                        ecosystem,
                        endpoint: Box::new(lit(endpoint)),
                        name: Box::new(lit(name)),
                        reference: Box::new(reference.clone())
                    }),
        "missing target: {:?}",
        artifacts(plan)
    );
    assert!(
        plan.effects
            .iter()
            .any(|e| e.operation.as_str() == "process.exec")
    );
    assert!(
        plan.effects.iter().any(|effect| {
            if ecosystem == ArtifactEcosystem::GithubRelease && op == "artifact.delete" {
                effect.operation.as_str() == "network.delete_request"
                    && effect.attributes.get("method")
                        == Some(&effinterp_proto::AttrValue::String("DELETE".into()))
            } else {
                effect.operation.as_str() == "network.upload"
            }
        }),
        "missing transport evidence for {op} {ecosystem:?} {endpoint} {name}"
    );
}

// New typed targets are not exercised by older command coverage. These rows
// catch lost remote mutations and false publication on local/dry/draft paths.
#[test]
fn artifact_command_behavior_matrix() {
    for (command, endpoint) in [
        ("docker push ghcr.io/acme/api:v2", "ghcr.io"),
        ("docker push acme/api:v2", "docker.io"),
        ("docker push index.docker.io/acme/api:v2", "docker.io"),
        ("docker push docker.io/acme/api:v2", "docker.io"),
        (
            "docker image push -q registry.example:5000/acme/api:v2",
            "registry.example:5000",
        ),
    ] {
        assert_target(
            &analyze(command, None),
            "artifact.publish",
            ArtifactEcosystem::Oci,
            endpoint,
            "acme/api",
            ArtifactReference::Tag { value: lit("v2") },
        );
    }
    assert_target(
        &analyze("docker push index.docker.io/alpine:V2", None),
        "artifact.publish",
        ArtifactEcosystem::Oci,
        "docker.io",
        "library/alpine",
        ArtifactReference::Tag { value: lit("V2") },
    );
    for command in ["docker push ghcr.io/acme/API:v2", "docker push acme/API:v2"] {
        let plan = analyze(command, Some(PACKAGE));
        assert!(artifacts(&plan).is_empty(), "false publication: {command}");
        assert!(
            plan.boundaries
                .iter()
                .any(|boundary| { boundary.domains.iter().any(|domain| domain.0 == "artifact") }),
            "missing artifact boundary: {command}"
        );
    }
    // An undefined option may take `sub` as its value, and a missing or
    // unproven value may relocate or suppress the request. Its package stays unresolved.
    for command in [
        "npm --unknown sub publish",
        "npm publish --registry",
        "npm publish --dry-run=maybe",
    ] {
        let plan = analyze(command, Some(PACKAGE));
        assert!(
            plan.effects.iter().any(|effect| matches!(
                &effect.resource,
                ResourceExpr::Concrete { identity: ResourceIdentity::Artifact { name, .. } }
                    if matches!(name.as_ref(), ResourceExpr::Unresolved { .. })
            )),
            "{command}"
        );
    }
    let all = analyze("docker push --all-tags ghcr.io/acme/api", None);
    assert!(
        matches!(artifacts(&all)[0].1, ResourceIdentity::Artifact { name, reference, .. } if **name == lit("acme/api") && matches!(reference.as_ref(), ArtifactReference::Tag { value: ResourceExpr::Pattern { .. } }))
    );
    let pattern = artifacts(&all)[0].1.clone();
    let mut concrete = pattern.clone();
    let ResourceIdentity::Artifact { reference, .. } = &mut concrete else {
        unreachable!()
    };
    *reference = Box::new(ArtifactReference::Tag { value: lit("v2") });
    assert!(matches!(
        effinterp_proto::satisfies(
            &effinterp_proto::QualifiedIdentity {
                realm: Default::default(),
                identity: concrete
            },
            &effinterp_proto::QualifiedExpr {
                realm: Default::default(),
                expr: ResourceExpr::Concrete { identity: pattern }
            },
            &effinterp_proto::Bindings::none(effinterp_proto::PathPlatform::Posix),
        ),
        effinterp_proto::Match::Satisfied { .. }
    ));
    assert!(!all.boundaries.is_empty());
    // NuGet's delete unlists the version: the published identity survives and
    // the owner can relist it, so this is the same shape as a gem yank.
    let nuget_delete = analyze("dotnet nuget delete package 1.0.0", None);
    let request = nuget_delete
        .effects
        .iter()
        .find(|effect| effect.operation.as_str() == "artifact.yank_request")
        .expect("dotnet nuget delete should produce an exact unlist request");
    assert_eq!(
        request.request_assurance,
        effinterp_proto::RequestAssurance::Exact
    );
    assert_eq!(
        request.attributes.get("package"),
        Some(&effinterp_proto::AttrValue::String("package".into()))
    );
    assert_eq!(
        request.attributes.get("version"),
        Some(&effinterp_proto::AttrValue::String("1.0.0".into()))
    );
    assert!(
        nuget_delete
            .effects
            .iter()
            .any(|effect| effect.operation.as_str() == "artifact.delete")
    );
    assert_target(
        &analyze("docker push alpine", None),
        "artifact.publish",
        ArtifactEcosystem::Oci,
        "docker.io",
        "library/alpine",
        ArtifactReference::Tag {
            value: lit("latest"),
        },
    );
    let symbolic = analyze("docker push ghcr.io/acme/api:$TAG", None);
    assert!(
        matches!(artifacts(&symbolic)[0].1, ResourceIdentity::Artifact { endpoint, name, reference, .. } if **endpoint == lit("ghcr.io") && **name == lit("acme/api") && !matches!(reference.value(), Some(ResourceExpr::Literal { .. })))
    );
    for command in [
        "docker push $ORG/api",
        "docker push $ORG/api:v2",
        "docker push $REGISTRY/acme/api:v2",
    ] {
        let symbolic = analyze(command, None);
        assert!(
            matches!(artifacts(&symbolic)[0].1, ResourceIdentity::Artifact { endpoint, name, reference, .. }
            if matches!(endpoint.as_ref(), ResourceExpr::Unresolved { .. })
                && matches!(name.as_ref(), ResourceExpr::Unresolved { .. })
                && if command.ends_with(":v2") {
                    reference.value() == Some(&lit("v2"))
                } else {
                    matches!(reference.value(), Some(ResourceExpr::Unresolved { .. }))
                })
        );
        assert!(
            symbolic
                .boundaries
                .iter()
                .any(|boundary| { boundary.domains.iter().any(|domain| domain.0 == "artifact") })
        );
    }
    // npm 11 publishes the current directory whatever the prefix names.
    for command in [
        "npm publish --tag beta --ignore-scripts",
        "npm --tag=beta publish . --ignore-scripts=true",
        "npm --prefix sub publish --tag beta --ignore-scripts",
    ] {
        let plan = analyze(command, Some(PACKAGE));
        for operation in ["artifact.publish", "artifact.publish_request"] {
            let effect = plan
                .effects
                .iter()
                .find(|effect| effect.operation.as_str() == operation)
                .unwrap();
            assert_eq!(
                effect.attributes.get("action"),
                Some(&effinterp_proto::AttrValue::String("publish".into()))
            );
            assert_eq!(
                effect.attributes.get("selection"),
                Some(&effinterp_proto::AttrValue::String("unknown".into()))
            );
        }
        assert_target(
            &plan,
            "artifact.publish",
            ArtifactEcosystem::Npm,
            "https://registry.example",
            "@acme/api",
            ArtifactReference::Version {
                value: lit("1.2.3"),
            },
        );
        assert!(
            plan.effects
                .iter()
                .any(|e| e.operation.as_str() == "artifact.publish"
                    && e.attributes.get("tag")
                        == Some(&effinterp_proto::AttrValue::String("beta".into())))
        );
        assert!(
            plan.effects
                .iter()
                .any(|e| e.operation.as_str() == "filesystem.read")
        );
    }
    for (command, reference) in [
        (
            "npm unpublish @acme/api@1.2.3 --registry https://registry.example",
            ArtifactReference::Version {
                value: lit("1.2.3"),
            },
        ),
        (
            "npm unpublish @acme/api --force",
            ArtifactReference::Whole {},
        ),
    ] {
        let plan = analyze(command, None);
        assert!(
            plan.effects
                .iter()
                .filter(|effect| effect.operation.as_str().starts_with("artifact.delete"))
                .all(|effect| !effect.attributes.contains_key("action")
                    && !effect.attributes.contains_key("selection"))
        );
        assert!(plan.boundaries.iter().all(|boundary| boundary.reason
            == effinterp_proto::BoundaryReason::ENVIRONMENT_CONFIGURATION));
        let physical = artifacts(&plan)
            .into_iter()
            .find(|(operation, _)| *operation == "artifact.delete")
            .expect("physical removal effect");
        assert!(
            matches!(physical.1, ResourceIdentity::Artifact { name, reference: got, .. } if **name == lit("@acme/api") && **got == reference)
        );
    }
    assert_target(
        &analyze("npm unpublish", Some(PACKAGE)),
        "artifact.delete",
        ArtifactEcosystem::Npm,
        "https://registry.example",
        "@acme/api",
        ArtifactReference::Version {
            value: lit("1.2.3"),
        },
    );
    for (command, registry) in [
        (
            "npm unpublish api@1.2.3 --registry https://cli.example",
            "https://cli.example",
        ),
        ("npm unpublish api@1.2.3", "https://manifest.example"),
        (
            "npm publish --registry https://cli.example --ignore-scripts",
            "https://cli.example",
        ),
    ] {
        assert_target(
            &analyze(
                command,
                Some(
                    r#"{"name":"api","version":"1.2.3","publishConfig":{"registry":"https://manifest.example"}}"#,
                ),
            ),
            if command.contains("unpublish") {
                "artifact.delete"
            } else {
                "artifact.publish"
            },
            ArtifactEcosystem::Npm,
            registry,
            "api",
            ArtifactReference::Version {
                value: lit("1.2.3"),
            },
        );
    }
    for command in ["pnpm publish", "bun publish", "yarn npm publish"] {
        let plan = analyze(command, Some(PACKAGE));
        assert!(
            matches!(artifacts(&plan)[0].1, ResourceIdentity::Artifact { name, reference, .. }
            if **name == lit("@acme/api") && reference.value() == Some(&lit("1.2.3")))
        );
    }
    for command in [
        "pnpm publish package.tgz",
        "bun publish package.tgz",
        "yarn publish package.tgz",
    ] {
        let archive = analyze(command, Some(PACKAGE));
        assert!(
            matches!(artifacts(&archive)[0].1, ResourceIdentity::Artifact { name, reference, .. }
            if matches!(name.as_ref(), ResourceExpr::Unresolved { .. }) && matches!(reference.value(), Some(ResourceExpr::Unresolved { .. })))
        );
    }
    let classic = analyze("yarn publish", Some(PACKAGE));
    assert!(
        matches!(artifacts(&classic)[0].1, ResourceIdentity::Artifact { name, reference, .. }
        if **name == lit("@acme/api") && matches!(reference.value(), Some(ResourceExpr::Unresolved { .. })))
    );
    let redirected = analyze(
        "pnpm publish",
        Some(r#"{"name":"api","version":"1.2.3","publishConfig":{"directory":"dist"}}"#),
    );
    assert!(
        matches!(artifacts(&redirected)[0].1, ResourceIdentity::Artifact { name, .. }
        if matches!(name.as_ref(), ResourceExpr::Unresolved { .. }))
    );
    let scoped = analyze(
        "npm publish --registry https://registry.example --ignore-scripts",
        Some(
            r#"{"name":"@acme/api","version":"1.2.3","publishConfig":{"registry":"https://registry.example"}}"#,
        ),
    );
    assert!(
        matches!(artifacts(&scoped)[0].1, ResourceIdentity::Artifact { endpoint, .. } if matches!(endpoint.as_ref(), ResourceExpr::Unresolved { .. }))
    );
    for (command, publication, hooks, directory) in [
        ("npm publish", true, true, "/w"),
        (
            "npm publish --dry-run=true --ignore-scripts false",
            false,
            true,
            "/w",
        ),
        ("npm publish pkg", true, true, "/w/pkg"),
        ("npm publish ./pkg", true, true, "/w/pkg"),
        ("npm publish /w/pkg", true, true, "/w/pkg"),
        ("npm publish pkg --dry-run", false, true, "/w/pkg"),
        ("npm publish pkg --ignore-scripts", true, false, "/w/pkg"),
        (
            "npm publish pkg --dry-run --ignore-scripts",
            false,
            false,
            "/w/pkg",
        ),
    ] {
        let plan = analyze(command, Some(PACKAGE));
        assert_eq!(!artifacts(&plan).is_empty(), publication, "{command}");
        if !publication {
            assert!(
                plan.effects
                    .iter()
                    .any(|e| e.operation.as_str() == "network.request")
            );
        }
        for output in ["hook-output", "prepared.txt"] {
            assert_eq!(
                plan.effects
                    .iter()
                    .any(|e| e.operation.as_str() == "process.exec"
                        && matches!(&e.resource, ResourceExpr::Concrete {
                        identity: ResourceIdentity::Process { executable, argv, .. }
                    } if executable == "touch" && *argv == vec![lit(output)])),
                hooks,
                "{command}: process for {output}"
            );
            assert_eq!(
                plan.effects
                    .iter()
                    .any(|e| e.operation.as_str() == "filesystem.metadata"
                        && matches!(&e.resource, ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { path }
                    } if *path == format!("{directory}/{output}"))),
                hooks,
                "{command}: filesystem effect for {output}"
            );
            assert!(
                !plan.effects.iter().any(|e| e.operation.as_str() == "filesystem.metadata"
                    && matches!(&e.resource, ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { path }
                    } if path.ends_with(&format!("/{output}")) && *path != format!("{directory}/{output}"))),
                "{command}: filesystem effect in the wrong directory for {output}"
            );
        }
    }
    for command in ["npm publish --dry-run", "npm unpublish --dry-run=true"] {
        assert!(artifacts(&analyze(command, Some(PACKAGE))).is_empty());
    }
    assert!(
        artifacts(&analyze(
            "npm publish",
            Some(r#"{"name":"private","version":"1.0.0","private":true}"#)
        ))
        .is_empty()
    );
    for manifest in [None, Some("{"), Some(r#"{"name":"api","version":"1.0.0"}"#)] {
        let plan = analyze("npm publish", manifest);
        assert!(
            matches!(artifacts(&plan)[0].1, ResourceIdentity::Artifact { endpoint, .. } if matches!(endpoint.as_ref(), ResourceExpr::Unresolved { .. }))
        );
    }
    for (command, op) in [
        (
            "gh release create v2 --repo github.example/acme/api",
            "artifact.publish",
        ),
        (
            "gh release create v2 --repo github.example/acme/api --unknown",
            "artifact.publish",
        ),
        (
            "gh release new --draft=true v2 -R github.example/acme/api",
            "artifact.create",
        ),
        (
            "gh release delete v2 --yes --repo=github.example/acme/api",
            "artifact.delete",
        ),
    ] {
        let plan = analyze(command, None);
        assert_target(
            &plan,
            op,
            ArtifactEcosystem::GithubRelease,
            "github.example",
            "acme/api",
            ArtifactReference::Tag { value: lit("v2") },
        );
        assert_eq!(artifacts(&plan).len(), 1);
    }
    for draft in ["--draft=1", "-d=T", "--draft=TRUE"] {
        let plan = analyze(
            &format!("gh release create v2 {draft} --verify-tag=1 -R acme/api"),
            None,
        );
        assert_eq!(artifacts(&plan)[0].0, "artifact.create", "{draft}");
        assert!(
            !plan
                .boundaries
                .iter()
                .any(|gap| gap.domains.iter().any(|d| d.0 == "git")),
            "{draft}"
        );
    }
    let draft_asset = analyze("gh release create v2 --draft false -R acme/api", None);
    assert_eq!(artifacts(&draft_asset)[0].0, "artifact.create");
    assert!(
        !draft_asset
            .effects
            .iter()
            .any(|e| e.operation.as_str() == "artifact.publish")
    );
    let release = analyze(
        "gh release create v2 asset.zip --notes-file notes.md --verify-tag -R acme/api",
        None,
    );
    assert_eq!(
        release
            .effects
            .iter()
            .filter(|e| e.operation.as_str() == "filesystem.read" && matches!(&e.resource, ResourceExpr::Concrete { identity: ResourceIdentity::FsPath { path } } if path.ends_with("asset.zip") || path.ends_with("notes.md")))
            .count(),
        2
    );
    assert!(
        !release
            .boundaries
            .iter()
            .any(|b| b.domains.iter().any(|d| d.0 == "git"))
    );
    let delete = analyze("gh release delete v2 -R acme/api --cleanup-tag", None);
    assert!(
        delete
            .boundaries
            .iter()
            .any(|b| b.domains.iter().any(|d| d.0 == "git"))
    );
    assert!(!delete.effects.iter().any(|e| e.operation.domain() == "git"));
    let stdin = analyze(
        "printf notes | gh release create v2 --notes unused --notes-file - -R acme/api",
        None,
    );
    assert!(
        stdin
            .effects
            .iter()
            .any(|e| e.operation.as_str() == "artifact.publish")
    );
    for command in [
        "docker push ghcr.io/acme/api:*",
        "docker push $IMAGE",
        "npm publish --registry=$REGISTRY",
        "gh release create $TAG -R acme/api",
    ] {
        let symbolic = analyze(command, Some(PACKAGE));
        assert!(!symbolic.boundaries.is_empty());
    }
    let missing = analyze("gh release create", None);
    assert!(
        matches!(artifacts(&missing)[0].1, ResourceIdentity::Artifact { endpoint, reference, .. } if matches!(endpoint.as_ref(), ResourceExpr::Unresolved { .. }) && matches!(reference.value(), Some(ResourceExpr::Unresolved { .. })))
    );
    for command in [
        "docker rmi api",
        "docker image rm api",
        "podman push api",
        "npm pack",
        "npm install --ignore-scripts",
        "gh release list",
        "gh release view v2",
        "docker pushy api",
        "npm publisher",
        "yarn unpublish",
        "gh release creates v2",
        "docker push api --platform linux/amd64",
        "docker push api --unknown",
        "docker push ghcr.io/acme/api@sha256:deadbeef",
        "docker push",
        "npm unpublish api@beta",
        "npm unpublish api@^1.2.3",
        "docker push ghcr.io/acme/api:v2 --all-tags",
        "docker --context prod push ghcr.io/acme/api:v2",
        "npm publish https://example/pkg.tgz",
        "gh release create v2 --repo",
        "gh release create v2 --draft=maybe",
    ] {
        let plan = analyze(command, Some(PACKAGE));
        assert!(artifacts(&plan).is_empty(), "false artifact for {command}");
    }
    // A workspace publication publishes the workspace's package, which the
    // current directory's package.json does not name.
    let workspace = analyze("npm publish --workspace acme", Some(PACKAGE));
    assert!(artifacts(&workspace).iter().any(|(operation, identity)| {
        *operation == "artifact.publish_request"
            && matches!(identity, ResourceIdentity::Artifact { name, .. } if matches!(name.as_ref(), ResourceExpr::Unresolved { .. }))
    }));
    // npm keeps the last value of a repeated option, and reads an undefined
    // key as a boolean that leaves the publication running.
    let repeated = analyze(
        "npm publish --registry https://a --registry https://b",
        None,
    );
    assert!(artifacts(&repeated).iter().any(|(operation, identity)| {
        *operation == "artifact.publish_request"
            && matches!(identity, ResourceIdentity::Artifact { endpoint, .. } if endpoint.as_ref() == &lit("https://b"))
    }));
    let undefined_key = analyze("npm publish package.tgz --unknown", None);
    assert!(
        undefined_key
            .effects
            .iter()
            .any(|effect| effect.operation.as_str() == "artifact.publish")
    );
}

#[test]
fn npm_project_controls_preserve_the_subcommand() {
    let baseline = analyze("npm ls", None);
    for command in [
        "npm --global ls",
        "npm --global=ls",
        "npm --global=false ls",
        "npm --global true ls",
        "npm --ignore-scripts ls",
        "npm --ignore-scripts=ls",
        "npm --ignore-scripts=true ls",
        "npm --ignore-scripts false ls",
        "npm --prefix sub ls",
        "npm --prefix=install ls",
        "npm --script-shell /bin/bash ls",
        "npm --script-shell=/bin/bash ls",
        "npm --workspace name ls",
        "npm --workspace=run ls",
        "npm --workspaces ls",
        "npm --workspaces=true ls",
        "npm --workspaces null ls",
        "npm --no-workspaces=false ls",
        "npm --no-workspaces=null ls",
    ] {
        let plan = analyze(command, None);
        assert_eq!(plan.boundaries, baseline.boundaries, "{command}");
    }
    for command in [
        "npm --prefix sub run test --help",
        "npm --workspace name --version run test",
        "npm --global ci",
        "npm --global=true clean-install",
        "npm_config_global=true npm ci",
    ] {
        let plan = analyze(command, Some(r#"{"scripts":{"test":"touch test-output"}}"#));
        assert!(plan.boundaries.is_empty(), "{command}");
        assert!(
            !plan
                .effects
                .iter()
                .any(|effect| effect.operation.as_str() != "process.exec"),
            "{command}"
        );
    }
    let local_ci = analyze("npm_config_global=true npm --global=false ci", None);
    assert!(
        local_ci
            .effects
            .iter()
            .any(|effect| effect.operation.as_str() == "network.download")
    );
}

struct WorkspaceManifests;

impl SourceResolver for WorkspaceManifests {
    fn source_mutation_disjoint(&self, _: &ResourceExpr, _: SourceRequest<'_>) -> bool {
        true
    }

    fn siblings(&self, _: &str) -> Option<Vec<String>> {
        None
    }

    fn resolve(&self, request: SourceRequest<'_>) -> SourceResponse {
        let manifest = match request.path {
            "/w/package.json" => {
                r#"{"name":"root","version":"1.2.3","scripts":{"check":"touch wrong-project","prepack":"touch root-packed"}}"#
            }
            "/w/app/package.json" => {
                r#"{"workspaces":["modules/one","modules/two","modules/missing"],"scripts":{"check":"touch wrong-project"}}"#
            }
            "/w/app/modules/one/package.json" => {
                r#"{"name":"module-one","version":"1.2.3","scripts":{"precheck":"touch before","check":"touch -- one","postcheck":"touch after","preinstall":"touch installed","preversion":"touch versioned","prepack":"touch packed"}}"#
            }
            "/w/app/modules/two/package.json" => {
                r#"{"version":"2.0.0","scripts":{"check":"touch -- two"}}"#
            }
            "/w/dist/package.json" => {
                r#"{"name":"dist","version":"1.2.3","scripts":{"prepublishOnly":"touch distribution","precheck":"touch before","check":"touch main","postcheck":"touch after"}}"#
            }
            "/w/dist/.npmrc" => "ignore-scripts=true\n",
            "/w/mixed/package.json" => r#"{"workspaces":["tools","packages/{one,two}"]}"#,
            "/w/mixed/tools/package.json" => r#"{"scripts":{"check":"touch tools-checked"}}"#,
            _ => {
                return SourceResponse::Refused(SourceRefusal::Unavailable(
                    UnavailableReason::Missing,
                ));
            }
        };
        SourceResponse::Source(manifest.as_bytes().to_vec())
    }
}

#[test]
fn npm_scripts_use_the_selected_manifest_directory_and_shell() {
    let engine = Engine::new().with_resolver(Box::new(WorkspaceManifests));
    let plan = analyze_with_engine(
        &engine,
        "npm --prefix=app --workspace module-one --workspace=two --ignore-scripts --script-shell=/bin/bash run check -- --argument",
    );
    let writes = |plan: &Plan| {
        plan.effects
            .iter()
            .filter(|effect| effect.operation.as_str() == "filesystem.create")
            .filter_map(|effect| match &effect.resource {
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } => Some(path.clone()),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let paths = writes(&plan);
    for path in ["/w/app/modules/one/one", "/w/app/modules/two/two"] {
        assert!(paths.contains(&path.to_string()), "{paths:?}");
    }
    assert!(
        !paths
            .iter()
            .any(|path| ["/before", "/after", "/wrong-project"]
                .iter()
                .any(|end| path.ends_with(end))),
        "{paths:?}"
    );
    let shell_commands = plan
        .execution_graph
        .nodes
        .iter()
        .filter_map(|node| match &node.subject {
            Subject::Exec { argv, cwd, .. }
                if argv.first().is_some_and(|arg| arg == "/bin/bash") =>
            {
                Some((argv, cwd.as_deref()))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    for (cwd, script) in [
        ("/w/app/modules/one", "touch -- one"),
        ("/w/app/modules/two", "touch -- two"),
    ] {
        assert!(
            shell_commands
                .iter()
                .any(|(argv, actual_cwd)| *actual_cwd == Some(cwd)
                    && argv[1] == "-c"
                    && argv[2].starts_with(script)
                    && argv[2].contains("--argument")),
            "{shell_commands:?}"
        );
    }

    let all = analyze_with_engine(&engine, "npm --prefix app --workspaces run check");
    let paths = writes(&all);
    for path in [
        "/w/app/modules/one/before",
        "/w/app/modules/one/after",
        "/w/app/modules/two/two",
    ] {
        assert!(paths.contains(&path.to_string()), "{paths:?}");
    }
    assert!(
        all.boundaries
            .iter()
            .any(|b| b.reason == BoundaryReason::UNRESOLVED_PACKAGE_SCRIPT)
    );

    for (command, output) in [
        (
            "npm --prefix /w/app/modules/one --script-shell /bin/bash install",
            "installed",
        ),
        (
            "npm --prefix app --workspace module-one --script-shell=/bin/bash version patch",
            "versioned",
        ),
        (
            "npm --prefix app --workspace=module-one --script-shell=/bin/bash pack --dry-run",
            "packed",
        ),
    ] {
        let plan = analyze_with_engine(&engine, command);
        assert!(
            writes(&plan).contains(&format!("/w/app/modules/one/{output}")),
            "{command}"
        );
        assert!(plan.execution_graph.nodes.iter().any(|node| matches!(&node.subject, Subject::Exec { argv, .. } if argv.first().is_some_and(|arg| arg == "/bin/bash"))), "{command}");
        let disabled = analyze_with_engine(&engine, &format!("{command} --ignore-scripts=true"));
        assert!(
            !writes(&disabled).contains(&format!("/w/app/modules/one/{output}")),
            "{command}"
        );
    }

    for command in [
        "npm --prefix app/modules/one run check",
        "npm --prefix=app/modules/one run check",
        "npm run check --prefix app/modules/one",
        "npm run check --prefix=app/modules/one",
        "npm run --prefix=app/modules/one check",
        "npm --global --prefix=app/modules/one run check",
    ] {
        let plan = analyze_with_engine(&engine, command);
        assert!(
            writes(&plan).contains(&"/w/app/modules/one/one".to_string()),
            "{command}"
        );
        assert!(
            !writes(&plan).contains(&"/w/wrong-project".to_string()),
            "{command}"
        );
    }
    let listing = analyze_with_engine(
        &engine,
        "npm --omit-lockfile-registry-resolved --prefix app --workspace module-one version",
    );
    for path in ["/w/app/package.json", "/w/app/modules/one/package.json"] {
        assert!(listing.effects.iter().any(|effect| {
            effect.operation.as_str() == "filesystem.read"
                && effinterp_proto::display_resource(&effect.resource) == format!("fs:{path}")
        }));
    }
    assert!(writes(&listing).is_empty());
    assert!(!listing.boundaries.iter().any(|boundary| {
        boundary.reason == BoundaryReason::UNRECOGNIZED_ARGUMENTS
            || boundary.reason == BoundaryReason::UNMODELED_SUBCOMMAND
    }));
    let unpublish = analyze_with_engine(&engine, "npm --prefix /w/app/modules/one unpublish");
    assert!(artifacts(&unpublish).iter().any(|(_, identity)| matches!(identity, ResourceIdentity::Artifact { name, .. } if **name == lit("module-one"))));
    let absent = analyze_with_engine(&engine, "npm --prefix missing run check");
    assert!(
        absent
            .boundaries
            .iter()
            .any(|b| b.reason == BoundaryReason::UNRESOLVED_PACKAGE_SCRIPT)
    );
    assert!(writes(&absent).is_empty());

    for selector in ["--workspace tools", "--workspaces"] {
        let plan =
            analyze_with_engine(&engine, &format!("npm --prefix mixed {selector} run check"));
        assert!(writes(&plan).contains(&"/w/mixed/tools/tools-checked".to_string()));
        assert!(
            plan.boundaries
                .iter()
                .any(|b| b.reason == BoundaryReason::UNRESOLVED_PACKAGE_SCRIPT)
        );
    }
    for command in [
        "npm --prefix dist run check",
        "npm --zz-unknown --prefix dist run check",
        "npm --prefix dist run check --zz-unknown",
    ] {
        let plan = analyze_with_engine(&engine, command);
        assert_eq!(writes(&plan), ["/w/dist/main"], "{command}");
    }
    let override_cli = analyze_with_engine(
        &engine,
        "npm --prefix dist --ignore-scripts=false run check",
    );
    assert_eq!(
        writes(&override_cli),
        ["/w/dist/before", "/w/dist/main", "/w/dist/after"]
    );

    for (command, expected) in [
        (
            "npm --prefix app --workspace module-one publish ./dist --dry-run",
            "/w/dist/distribution",
        ),
        (
            "npm --prefix app --workspace module-one publish . --dry-run",
            "/w/app/modules/one/packed",
        ),
        ("npm --script-shell=bash pack . --dry-run", "/w/root-packed"),
    ] {
        let plan = analyze_with_engine(&engine, command);
        assert_eq!(writes(&plan), [expected], "{command}");
    }
}

#[test]
fn positional_npm_exec_runs_under_the_selected_shell_and_separates_install_hooks() {
    for command in [
        "npm --script-shell=bash exec -- npm ls",
        "npm --script-shell bash exec --package=npm -- npm ls",
        "npm --script-shell=bash --ignore-scripts exec -- npm ls",
        "npm --script-shell=bash --ignore-scripts exec --package=npm -- npm ls",
    ] {
        let plan = analyze(command, None);
        assert!(
            plan.execution_graph
                .nodes
                .iter()
                .any(|node| matches!(&node.subject,
                    Subject::Exec { argv, .. } if argv.first().is_some_and(|name| name == "bash")
                )),
            "{command}"
        );
        assert!(
            plan.boundaries
                .iter()
                .any(|b| b.reason == BoundaryReason::UNMODELED_SUBCOMMAND
                    && b.detail.as_deref() == Some("npm ls")),
            "{command}"
        );
        assert_eq!(
            plan.boundaries
                .iter()
                .any(|b| b.reason == BoundaryReason::PACKAGE_SCRIPTS),
            !command.contains("--ignore-scripts"),
            "{command}"
        );
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.as_str() == "network.download"),
            "{command}"
        );
    }
}

#[test]
fn registry_owners_preserve_actions_and_reject_incomplete_selection() {
    for (command, count) in [
        ("npm owner add alice left-pad", 1),
        (
            "npm author remove mallory left-pad --no-dry-run --no-json",
            1,
        ),
        ("npm owner rm mallory --otp=123456", 1),
        ("cargo owner --add alice --remove bob crate-name", 2),
        ("gem owner rack -a alice -rbob --key release", 2),
    ] {
        let plan = analyze(command, Some(PACKAGE));
        let changes: Vec<_> = plan
            .effects
            .iter()
            .filter(|effect| effect.operation.as_str() == "artifact.owner_change")
            .collect();
        assert_eq!(changes.len(), count, "{command}");
        assert!(
            plan.boundaries.iter().any(|boundary| {
                boundary.reason == effinterp_proto::BoundaryReason::ENVIRONMENT_CONFIGURATION
            }),
            "{command}"
        );
        assert!(
            changes
                .iter()
                .all(|effect| effect.attributes.contains_key("principal")
                    && effect.attributes.contains_key("action")
                    && effect.attributes.get("active")
                        == Some(&effinterp_proto::AttrValue::Bool(true))
                    && effect.attributes.get("dry_run")
                        == Some(&effinterp_proto::AttrValue::Bool(false)))
        );
        assert!(
            !plan
                .effects
                .iter()
                .any(|effect| effect.operation.as_str() == "artifact.delete")
        );
        for effect in &changes {
            assert_eq!(
                effect.attributes.get("scope"),
                Some(&effinterp_proto::AttrValue::String("whole".into()))
            );
            if command.starts_with("npm") {
                assert!(
                    matches!(&effect.resource, ResourceExpr::Concrete { identity: ResourceIdentity::Artifact { ecosystem: ArtifactEcosystem::Npm, name, reference, .. } }
                    if matches!(name.as_ref(), ResourceExpr::Literal { .. }) && matches!(reference.as_ref(), ArtifactReference::Whole {}))
                );
            }
        }
        if count == 2 {
            for (action, principal) in [("add", "alice"), ("remove", "bob")] {
                assert!(changes.iter().any(|effect| effect.attributes.get("action")
                    == Some(&effinterp_proto::AttrValue::String(action.into()))
                    && effect.attributes.get("principal")
                        == Some(&effinterp_proto::AttrValue::String(principal.into()))));
            }
        }
    }
    let npm_dry_run = analyze("npm owner add alice left-pad --dry-run", Some(PACKAGE));
    assert!(npm_dry_run.effects.iter().any(|effect| {
        effect.operation.as_str() == "artifact.owner_change"
            && effect.attributes.get("active") == Some(&effinterp_proto::AttrValue::Bool(true))
            && effect.attributes.get("dry_run") == Some(&effinterp_proto::AttrValue::Bool(false))
    }));
    let missing_package = analyze("npm owner add alice", None);
    assert!(
        missing_package
            .boundaries
            .iter()
            .any(|boundary| { boundary.reason == effinterp_proto::BoundaryReason::MODEL_COVERAGE })
    );
    // npm reads an undefined configuration key as a boolean and still runs
    // the owner change.
    let undefined_key = analyze("npm owner rm alice left-pad --unknown", None);
    assert!(
        undefined_key
            .effects
            .iter()
            .any(|effect| effect.operation.as_str() == "artifact.owner_change")
    );
    for command in [
        "npm owner rm",
        "cargo owner --list crate-name",
        "cargo owner --add",
        "cargo owner --remove --registry crates-io",
        "gem owner rack",
        "gem owner rack --add",
        "gem owner -a alice",
    ] {
        let plan = analyze(command, None);
        assert!(
            !plan
                .effects
                .iter()
                .any(|effect| effect.operation.as_str() == "artifact.owner_change"),
            "{command}"
        );
        assert!(!plan.boundaries.is_empty(), "{command}");
    }
    // Neither `cargo owner` nor `gem owner` defines --dry-run; an option the
    // reading does not know keeps the change the other words name.
    for command in [
        "cargo owner --add alice crate-name --dry-run",
        "gem owner rack -a alice --dry-run",
        "gem owner rack -a alice --unknown",
        "gem --unknown owner rack -a alice",
        "pnpm --unknown owner rm alice left-pad",
        "yarn owner remove alice left-pad --unknown",
    ] {
        let plan = analyze(command, None);
        assert!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.as_str() == "artifact.owner_change"),
            "{command}"
        );
        assert!(
            plan.boundaries
                .iter()
                .any(|boundary| boundary.reason.as_str() == "unrecognized_arguments"),
            "{command}"
        );
    }
    let owners = analyze("npm owner ls left-pad", None);
    assert!(owners.boundaries.is_empty());
    assert!(
        owners
            .effects
            .iter()
            .any(|effect| effect.operation.as_str() == "network.request")
    );
    let plan = analyze("npm unpublish left-pad@1.3.0 --dry-run", None);
    assert!(
        plan.effects
            .iter()
            .any(|effect| effect.operation.as_str() == "network.request")
    );
    assert!(!plan.effects.iter().any(|effect| matches!(
        effect.operation.as_str(),
        "artifact.delete" | "artifact.remove_request"
    )));
    assert!(!plan.boundaries.iter().any(|boundary| {
        boundary
            .detail
            .as_deref()
            .is_some_and(|detail| detail.contains("publication hooks"))
    }));

    for command in [
        "npm install --save-dev typescript",
        "npm pack",
        "npm publish --dry-run",
        "npm publish --help",
        "npm unpublish left-pad --help",
        "npm owner ls left-pad",
        "gem owner rack",
    ] {
        let plan = analyze(command, None);
        assert!(
            !plan.effects.iter().any(|effect| matches!(
                effect.operation.as_str(),
                "artifact.publish"
                    | "artifact.publish_request"
                    | "artifact.delete"
                    | "artifact.remove_request"
                    | "artifact.owner_change"
            )),
            "false registry mutation: {command}"
        );
    }

    let install = analyze("npm install --save-dev typescript", None);
    assert!(install.effects.iter().any(|effect| {
        effect.operation.as_str() == "filesystem.write"
            && effect.attributes.get("disclosure")
                == Some(&effinterp_proto::AttrValue::String("contents".into()))
    }));
}

#[test]
fn gem_yank_attached_version() {
    for command in [
        "gem yank example -v1.2.3 -v1.2.3",
        "gem --unknown yank example -v1.2.3 -v1.2.3",
        "gem yank example -v1.2.3 -v1.2.3 --unknown",
    ] {
        let plan = analyze(command, None);
        assert!(
            plan.effects.iter().any(|effect| {
                effect.operation.as_str() == "artifact.yank_request"
                    && effect.attributes.get("version")
                        == Some(&effinterp_proto::AttrValue::String("1.2.3".into()))
                    && effect.attributes.get("package")
                        == Some(&effinterp_proto::AttrValue::String("example".into()))
            }),
            "{command}"
        );
    }
    for command in [
        "gem -v yank example",
        "gem yank example -v1.2.3 -h",
        "gem --unknown yank example -v1.2.3 --help",
    ] {
        assert!(
            analyze(command, None)
                .effects
                .iter()
                .all(|effect| { effect.operation.as_str() != "artifact.yank_request" }),
            "{command}"
        );
    }
}

#[test]
fn npm_repeated_boolean_last_wins() {
    let unpublish = analyze("npm unpublish api@1.2.3 --dry-run --no-dry-run", None);
    assert!(
        artifacts(&unpublish)
            .iter()
            .any(|(operation, _)| *operation == "artifact.delete"),
        "the later --no-dry-run makes the unpublish real"
    );
    for command in [
        "npm unpublish api@1.2.3 --no-dry-run --dry-run",
        "npm --unknown unpublish api@1.2.3 --dry-run",
        "npm -Z unpublish api@1.2.3 --dry-run",
    ] {
        assert!(artifacts(&analyze(command, None)).is_empty(), "{command}");
    }
}

#[test]
fn pnpm_dlx_package_option() {
    // `--package` selects packages only before `dlx`; pnpm stops parsing its
    // options there, so after it the word is the package operand.
    for (command, owner_change) in [
        ("pnpm --package npm dlx npm owner add alice left-pad", true),
        ("pnpm dlx --package=npm npm owner add alice left-pad", false),
    ] {
        let plan = analyze(command, None);
        assert_eq!(
            plan.effects
                .iter()
                .any(|effect| effect.operation.as_str() == "artifact.owner_change"),
            owner_change,
            "{command}"
        );
    }
}
