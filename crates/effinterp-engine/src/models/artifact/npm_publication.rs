use effinterp_proto::{
    ArtifactEcosystem, ArtifactReference, AttrValue, BoundaryReason, CoverageLevel, Domain,
    ExecutionEdgeKind, ProvenanceKind, ProvenanceRef, ResourceExpr,
};

use super::artifact_effects::{
    artifact_boundary, artifact_environment_boundary, artifact_resource, emit_artifact_mutation,
    literal_artifact_field, unresolved_artifact,
};
use super::npm_options::{
    NpmSetting, npm_environment_setting, npm_options, unrecognized_npm_options,
};
use super::package_metadata::package_metadata;
use super::registry_ownership::registry_ownership_dispatch;
use crate::SourcePurpose;
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::{Attrs, arg_effect, reviewed_source_node};
use crate::models::pkgmgr::npm_project::{NpmDirectory, npm_projects};
use crate::models::pkgmgr::package_script_subject;
use crate::nest::{SourceResolution, Transition, word_resource};
use crate::value::unresolved_resource;
use crate::word::Word;

/// An exact npm version has three numeric core components, with optional suffixes.
pub(super) fn exact_npm_version(version: &str) -> bool {
    let core = version.split(['-', '+']).next().unwrap_or_default();
    let parts: Vec<_> = core.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
        && version
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-+".contains(&byte))
}

/// Check registry ownership before modeling npm publish and unpublish.
pub(in crate::models) fn npm_artifact_dispatch(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
) -> bool {
    if registry_ownership_dispatch(builder, ctx, node) {
        return true;
    }
    let parsed = npm_options(ctx, 1);
    let Some((subindex, sub)) = parsed.select(ctx, 1, &["publish", "unpublish"]) else {
        return false;
    };
    let operands: Vec<usize> = parsed
        .operands
        .iter()
        .copied()
        .filter(|operand| *operand > subindex)
        .collect();
    let publish = sub == "publish";
    let node = reviewed_source_node(
        builder,
        ctx,
        node,
        "npm/publication@11:https://docs.npmjs.com/cli/v11/commands/npm-publish/;https://docs.npmjs.com/cli/v11/commands/npm-unpublish/;https://docs.npmjs.com/cli/v11/configuring-npm/package-json/;https://docs.npmjs.com/cli/v11/using-npm/scripts/",
    );
    // A workspace publish uses the selected packages only for the implicit
    // package or a literal dot. An explicit non-dot spec is an ordinary publish.
    let workspace = parsed.selects_workspaces()
        && (!publish
            || operands.is_empty()
            || operands
                .iter()
                .any(|&index| ctx.argv[index].as_literal() == Some(".")));
    if !(publish && workspace)
        && operands
            .iter()
            .filter(|operand| !parsed.maybe_value(**operand))
            .count()
            > 1
    {
        artifact_boundary(
            builder,
            node,
            &["artifact", "network", "filesystem", "process"],
            BoundaryReason::MODEL_COVERAGE,
            "npm publication selection is unmodeled",
        );
        return true;
    }
    let projects = if publish && !workspace {
        // Publish resolves `.` or its operand in the invocation directory.
        vec![NpmDirectory::Invocation]
    } else {
        npm_projects(builder, ctx, node, subindex, &parsed)
    };
    let operand = if publish && workspace {
        None
    } else {
        operands.first().copied()
    };
    for directory in projects {
        let project = directory.context(ctx);
        npm_publication_request(
            builder,
            &project,
            node,
            &parsed,
            subindex,
            publish,
            operand,
            matches!(directory, NpmDirectory::Unresolved),
        );
    }
    if parsed.unresolved {
        unrecognized_npm_options(builder, node);
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn npm_publication_request(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    node: ProvenanceRef,
    parsed: &super::npm_options::NpmOptions,
    subindex: usize,
    publish: bool,
    operand: Option<usize>,
    elsewhere: bool,
) {
    // Which word is the package is unproven when the first operand may be an
    // unresolved option's value.
    let uncertain = operand.is_some_and(|index| parsed.maybe_value(index));
    // An option this reading does not understand may select another package,
    // so the current one's manifest still supplies the hooks that may run but
    // not the package's identity.
    let unsettled = uncertain || (parsed.unresolved && (publish || operand.is_none()));
    // The command line decides a dry run before the environment does. Only a
    // proven true value suppresses the request.
    let dry_run = match parsed.setting("dry-run") {
        NpmSetting::Unset => npm_environment_setting(ctx, "dry-run") == NpmSetting::Proven,
        setting => setting == NpmSetting::Proven,
    };
    let ignore_scripts = parsed.setting("ignore-scripts") == NpmSetting::Proven;
    let mut manifest = None;
    let mut source_node = node;
    let mut directory = ".".to_string();
    let tarball = publish
        && !elsewhere
        && !uncertain
        && operand.is_some_and(|index| {
            ctx.argv[index].as_literal().is_some_and(|path| {
                !path.contains("://") && (path.ends_with(".tgz") || path.ends_with(".tar.gz"))
            })
        });
    if publish && !tarball && !ignore_scripts {
        artifact_environment_boundary(
            builder,
            node,
            &["filesystem", "process", "network", "artifact"],
            BoundaryReason::PACKAGE_SCRIPTS,
            "npm publication hooks may execute arbitrary code, including during dry-run",
        );
    }
    if tarball {
        arg_effect(
            builder,
            ctx,
            node,
            operand.unwrap() as u32,
            "filesystem.read",
            ctx.resolve_fs_word(&ctx.argv[operand.unwrap()]),
            Attrs::new(),
        );
        artifact_boundary(
            builder,
            node,
            &["artifact", "filesystem"],
            BoundaryReason::MODEL_COVERAGE,
            "npm archive package identity is unavailable",
        );
    } else if elsewhere {
        artifact_boundary(
            builder,
            node,
            &["artifact", "filesystem"],
            BoundaryReason::MODEL_COVERAGE,
            "npm workspace, global or prefix selection leaves the package directory unresolved",
        );
    } else {
        if publish
            && !uncertain
            && let Some(index) = operand
        {
            let Some(path) = ctx.argv[index].as_literal() else {
                artifact_boundary(
                    builder,
                    node,
                    &["artifact", "filesystem"],
                    BoundaryReason::MODEL_COVERAGE,
                    "symbolic npm publication directory",
                );
                return;
            };
            if path.is_empty()
                || path.contains("://")
                || (path.ends_with(".tgz") || path.ends_with(".tar.gz"))
                || path.starts_with('@')
            {
                artifact_boundary(
                    builder,
                    node,
                    &["artifact", "filesystem", "network"],
                    BoundaryReason::MODEL_COVERAGE,
                    "npm tarball, URL, and package-spec publication are unmodeled",
                );
                return;
            }
            directory = path.into();
        }
        let path = if directory == "." {
            "package.json".into()
        } else {
            format!("{directory}/package.json")
        };
        arg_effect(
            builder,
            ctx,
            node,
            operand.unwrap_or(subindex) as u32,
            "filesystem.read",
            ctx.resolve_fs_word(&Word::literal(&path)),
            Attrs::new(),
        );
        builder.declare_coverage(Domain::new("filesystem"), CoverageLevel::Full);
        // With an explicit package operand the local manifest is optional
        // configuration. Its absence cannot hide the selected package/version.
        if !publish && operand.is_some() {
            if let Some((origin, value)) = package_metadata(builder, ctx, &path) {
                source_node = builder.node(ProvenanceKind::ToolArgument { name: origin }, &[node]);
                manifest = Some(value);
            }
        } else if let SourceResolution::Source { origin, source } =
            ctx.resolve_source_operand(builder, &path, SourcePurpose::InvocationInput)
        {
            source_node = builder.node(
                ProvenanceKind::ToolArgument {
                    name: origin.clone(),
                },
                &[node],
            );
            manifest = serde_json::from_str::<serde_json::Value>(&source).ok();
            if manifest.is_none() {
                ctx.nest.record_unsupported_source(builder, &origin);
            }
        }
        if manifest.is_none() && (publish || operand.is_none()) {
            artifact_boundary(
                builder,
                node,
                &["artifact", "filesystem"],
                BoundaryReason::MODEL_COVERAGE,
                "npm package.json is missing, refused, or malformed",
            );
        }
    }
    let field = |name: &str| {
        manifest
            .as_ref()
            .and_then(|v| v.get(name))
            .and_then(|v| v.as_str())
            .filter(|v| !v.is_empty() && (name != "version" || exact_npm_version(v)))
            .map(literal_artifact_field)
            .unwrap_or_else(unresolved_artifact)
    };
    let (name, reference) = if unsettled {
        (
            unresolved_artifact(),
            ArtifactReference::Version {
                value: unresolved_artifact(),
            },
        )
    } else if !publish && let Some(index) = operand {
        match ctx.argv[index].as_literal() {
            Some(spec) => {
                let split = spec.rfind('@').filter(|index| *index > 0);
                let (name, version) = split.map_or((spec, None), |index| {
                    (&spec[..index], Some(&spec[index + 1..]))
                });
                if name.is_empty()
                    || name.contains(":")
                    || version.is_some_and(|v| !exact_npm_version(v))
                    || (name.contains('/')
                        && (!name.starts_with('@') || name.matches('/').count() != 1))
                {
                    artifact_boundary(
                        builder,
                        node,
                        &["artifact", "network"],
                        BoundaryReason::MODEL_COVERAGE,
                        "npm unpublish requires a package and optional exact version",
                    );
                    return;
                }
                (
                    literal_artifact_field(name),
                    version.map_or(ArtifactReference::Whole {}, |v| {
                        ArtifactReference::Version {
                            value: literal_artifact_field(v),
                        }
                    }),
                )
            }
            None => {
                artifact_boundary(
                    builder,
                    node,
                    &["artifact"],
                    BoundaryReason::MODEL_COVERAGE,
                    "symbolic npm package spec leaves version scope unresolved",
                );
                (
                    unresolved_artifact(),
                    ArtifactReference::Version {
                        value: unresolved_artifact(),
                    },
                )
            }
        }
    } else {
        (
            field("name"),
            ArtifactReference::Version {
                value: field("version"),
            },
        )
    };
    if name == unresolved_artifact() || reference.value() == Some(&unresolved_artifact()) {
        artifact_boundary(
            builder,
            node,
            &["artifact"],
            BoundaryReason::MODEL_COVERAGE,
            "npm package name or exact version is unavailable",
        );
    }
    let selected_manifest = manifest.as_ref().filter(|manifest| {
        manifest
            .get("name")
            .and_then(|v| v.as_str())
            .is_some_and(|manifest_name| name == literal_artifact_field(manifest_name))
    });
    let config = selected_manifest.and_then(|v| v.get("publishConfig"));
    let registry = parsed.value("registry").map(word_resource);
    let config_registry = config
        .and_then(|v| v.get("registry"))
        .and_then(|v| v.as_str())
        .filter(|v| !v.is_empty())
        .map(literal_artifact_field);
    let env_registry = ctx.environment_value("npm_config_registry");
    let mut endpoint = registry
        .or(config_registry)
        .or(env_registry)
        .unwrap_or_else(unresolved_artifact);
    // A scope-specific registry can override generic registry evidence. Only
    // publishConfig for that exact scope establishes the scoped destination here.
    if let ResourceExpr::Literal { value } = &name
        && value.starts_with('@')
    {
        let scope = value.split('/').next().unwrap();
        let scoped = config
            .and_then(|v| v.get(format!("{scope}:registry")))
            .and_then(|v| v.as_str())
            .filter(|v| !v.is_empty())
            .map(literal_artifact_field);
        if let Some(scoped) = scoped {
            endpoint = scoped;
        } else {
            endpoint = unresolved_artifact();
        }
    }
    if !matches!(&endpoint, ResourceExpr::Literal { value } if value.starts_with("https://") || value.starts_with("http://"))
    {
        endpoint = unresolved_artifact();
        artifact_environment_boundary(
            builder,
            node,
            &["artifact", "network"],
            BoundaryReason::ENVIRONMENT_CONFIGURATION,
            "npm registry configuration is unavailable or symbolic",
        );
    }
    if parsed
        .value("tag")
        .is_some_and(|tag| tag.as_literal().is_none())
    {
        artifact_boundary(
            builder,
            node,
            &["artifact"],
            BoundaryReason::MODEL_COVERAGE,
            "npm distribution tag is symbolic; package version remains independent",
        );
    }
    let mut attrs = Attrs::new();
    attrs.insert("active".into(), AttrValue::Bool(true));
    attrs.insert("dry_run".into(), AttrValue::Bool(false));
    attrs.insert("package_manager".into(), AttrValue::String("npm".into()));
    attrs.insert("ecosystem".into(), AttrValue::String("npm".into()));
    if publish {
        attrs.insert("action".into(), AttrValue::String("publish".into()));
        attrs.insert("selection".into(), AttrValue::String("unknown".into()));
    }
    if let Some(tag) = parsed
        .text("tag")
        .or_else(|| config.and_then(|v| v.get("tag")).and_then(|v| v.as_str()))
    {
        attrs.insert("tag".into(), AttrValue::String(tag.into()));
    }
    if let Some(private) = selected_manifest
        .and_then(|v| v.get("private"))
        .and_then(|v| v.as_bool())
    {
        attrs.insert("private".into(), AttrValue::Bool(private));
    }
    if publish && !tarball {
        artifact_boundary(
            builder,
            node,
            &["filesystem"],
            BoundaryReason::MODEL_COVERAGE,
            "npm pack rules and packed file inventory are unmodeled",
        );
    }
    if !ignore_scripts
        && publish
        && let Some(manifest) = &manifest
    {
        for hook in [
            "prepublishOnly",
            "prepack",
            "prepare",
            "postpack",
            "publish",
            "postpublish",
        ] {
            if let Some(source) = manifest
                .get("scripts")
                .and_then(|v| v.get(hook))
                .and_then(|v| v.as_str())
            {
                let launch_dir = NpmDirectory::from_operand(ctx, Some(&directory));
                let project = launch_dir.context(ctx);
                let Some(subject) =
                    package_script_subject(builder, &project, Some(parsed), source.into())
                else {
                    continue;
                };
                {
                    let cwd_resource = Some(ctx.resolve_fs_word(&Word::literal(&directory)));
                    let cwd_node = (cwd_resource.as_ref() == ctx.cwd_resource.as_ref())
                        .then_some(ctx.cwd_node)
                        .flatten();
                    ctx.nest.nest(
                        builder,
                        Transition::file(subject)
                            .origin(format!("{directory}/package.json"))
                            .kind(ExecutionEdgeKind::PackageHook)
                            .source_cwd(project.runtime_cwd)
                            .runtime_cwd(project.runtime_cwd)
                            .cwd(cwd_resource, cwd_node),
                        &[source_node],
                        ctx.depth,
                    );
                };
            }
        }
    }
    if !(dry_run
        || (publish
            && !unsettled
            && manifest
                .as_ref()
                .and_then(|v| v.get("private"))
                .and_then(|v| v.as_bool())
                == Some(true)))
    {
        emit_artifact_mutation(
            builder,
            ctx,
            node,
            (source_node != node).then_some(source_node),
            operand.unwrap_or(subindex),
            if publish {
                "artifact.publish"
            } else {
                "artifact.delete"
            },
            artifact_resource(ArtifactEcosystem::Npm, endpoint, name, reference),
            attrs,
            Some(effinterp_proto::RequestAssurance::Exact),
        );
    } else {
        let endpoint = match &endpoint {
            ResourceExpr::Literal { value } => {
                crate::models::net::parse_network_endpoint_operand(value)
                    .map(|identity| ResourceExpr::Concrete { identity })
            }
            _ => None,
        }
        .unwrap_or(unresolved_resource("network"));
        arg_effect(
            builder,
            ctx,
            source_node,
            operand.unwrap_or(subindex) as u32,
            "network.request",
            endpoint,
            Attrs::new(),
        );
        artifact_environment_boundary(
            builder,
            node,
            &["network", "filesystem"],
            BoundaryReason::ENVIRONMENT_CONFIGURATION,
            "npm registry checks can occur without direct publication or deletion",
        );
    }
}
