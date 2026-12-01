use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain,
    Effect, ExecutionNodeRef, ExecutionRealm, Modality, Operation, PathPlatform, ProvenanceKind,
    ProvenanceRef, ResourceExpr,
};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::args::{self, FlagSpec};
use crate::models::common::{arg_effect, arg_node, program_input_attrs, program_output_attrs};
use crate::value::unresolved_resource;
use crate::word::Word;

/// Unknown options on Cargo fmt, package or yank leave an invocation boundary.
pub(super) fn cargo_package_dispatch(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    command: usize,
) -> bool {
    let (verb, model_id) = match ctx.argv.get(command).and_then(Word::as_literal) {
        Some(verb @ "fmt") => (verb, "cargo/fmt@1:https://github.com/rust-lang/rustfmt"),
        Some(verb @ "package") => (
            verb,
            "cargo/package@1:https://doc.rust-lang.org/cargo/commands/cargo-package.html",
        ),
        Some(verb @ "yank") => (
            verb,
            "cargo/yank@1:https://doc.rust-lang.org/cargo/commands/cargo-yank.html",
        ),
        _ => return false,
    };
    let spec = FlagSpec {
        allow_abbreviation: false,
        value_flags: match verb {
            "fmt" => &["--manifest-path", "-p", "--package", "--message-format"],
            "package" => &[
                "--manifest-path",
                "-p",
                "--package",
                "--target-dir",
                "--target",
                "--registry",
                "--index",
                "--exclude",
                "--features",
                "-F",
                "--jobs",
                "-j",
                "--config",
                "--color",
                "-Z",
            ],
            _ => &["--version", "--vers", "--registry", "--index", "--token"],
        },
        known_flags: match verb {
            "fmt" => &[
                "--check",
                "--all",
                "-q",
                "--quiet",
                "-v",
                "--verbose",
                "-h",
                "--help",
            ],
            "package" => &[
                "--list",
                "-l",
                "--no-verify",
                "--no-metadata",
                "--exclude-lockfile",
                "--allow-dirty",
                "--locked",
                "--offline",
                "--frozen",
                "--workspace",
                "--all-features",
                "--no-default-features",
                "-q",
                "--quiet",
                "-v",
                "--verbose",
                "-h",
                "--help",
            ],
            _ => &["-q", "--quiet", "-v", "--verbose", "-h", "--help"],
        },
    };
    let argv = &ctx.argv[command..];
    let mut scanned = if verb == "package" {
        args::scan_clap(argv, &spec)
    } else {
        args::scan_with_value_indices(argv, &spec, true)
    };
    let rejected = |flag: &args::Flag<'_>| {
        if spec.value_flags.contains(&flag.name) {
            flag.value.as_ref().is_none_or(|value| {
                value.as_literal().map_or(verb != "package", |literal| {
                    literal.is_empty() || verb != "package" && literal.starts_with('-')
                })
            })
        } else {
            argv[flag.index as usize]
                .as_literal()
                .is_none_or(|value| value.contains('='))
                || scanned
                    .unknown_flags
                    .iter()
                    .any(|(index, _)| *index == flag.index)
        }
    };
    let invalid = !scanned.unknown_flags.is_empty()
        || verb != "package"
            && argv[1..].iter().any(|word| {
                word.as_literal().is_none_or(|value| {
                    value
                        .split_once('=')
                        .is_some_and(|(key, _)| spec.known_flags.contains(&key))
                })
            })
        || scanned.flags.iter().any(rejected);
    let extra_operands = scanned.operands.len() > usize::from(verb == "yank");
    if invalid || extra_operands {
        builder.boundary(Boundary {
            reason: BoundaryReason::UNRECOGNIZED_ARGUMENTS,
            class: BoundaryClass::Unmodeled,
            scope: BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: vec![
                Domain::new("filesystem"),
                Domain::new("process"),
                Domain::new("artifact"),
                Domain::new("network"),
            ],
            provenance: vec![model_node],
            limit: None,
            detail: Some(format!("cargo {verb} options are not statically supported")),
        });
        if verb != "package" || extra_operands {
            return true;
        }
        builder.argument_rejection(model_node, "Cargo may reject a package option");
        let rejected_flags: Vec<_> = scanned
            .flags
            .iter()
            .filter(|flag| rejected(flag))
            .map(|flag| flag.index)
            .collect();
        scanned
            .flags
            .retain(|flag| !rejected_flags.contains(&flag.index));
    }
    if scanned.has(&["-h", "--help"]) {
        return true;
    }
    let provenance: Vec<_> = (command..ctx.argv.len())
        .map(|index| arg_node(builder, ctx, index as u32))
        .chain([model_node])
        .collect();
    let node = builder.node(
        ProvenanceKind::ModelApplication {
            model: model_id.into(),
        },
        &provenance,
    );
    if verb == "yank" {
        let operand = scanned
            .operands
            .first()
            .and_then(|(_, word)| word.as_literal());
        let (name, attached_version) = operand.map_or((None, None), |value| {
            value
                .split_once('@')
                .map_or((Some(value), None), |(name, version)| {
                    (Some(name), Some(version))
                })
        });
        let version = scanned
            .value_of(&["--version", "--vers"])
            .and_then(Word::as_literal)
            .or(attached_version);
        if version.is_none_or(str::is_empty)
            || name == Some("")
            || scanned.values_of(&["--version", "--vers"]).len()
                > usize::from(attached_version.is_none())
        {
            return true;
        }
        let mut attrs = std::collections::BTreeMap::from([
            ("package_manager".into(), AttrValue::String("cargo".into())),
            ("ecosystem".into(), AttrValue::String("crates.io".into())),
            ("action".into(), AttrValue::String("yank".into())),
        ]);
        for (key, value) in [
            ("package", name),
            ("version", version),
            (
                "registry_name",
                scanned.value_of(&["--registry"]).and_then(Word::as_literal),
            ),
            (
                "registry",
                scanned.value_of(&["--index"]).and_then(Word::as_literal),
            ),
        ] {
            if let Some(value) = value {
                attrs.insert(key.into(), AttrValue::String(value.into()));
            }
        }
        if name.is_none() {
            builder.boundary(Boundary {
                reason: BoundaryReason::OBSERVATION_UNAVAILABLE,
                class: BoundaryClass::Unresolved,
                scope: BoundaryScope::Invocation,
                affected_resource: Some(ctx.resolve_fs_word(&Word::literal("Cargo.toml"))),
                callee: None,
                domains: vec![Domain::new("artifact")],
                provenance: vec![node],
                limit: None,
                detail: Some(
                    "cargo yank requires the current package manifest for an omitted crate name"
                        .into(),
                ),
            });
            return true;
        }
        builder.effect(Effect {
            id: Default::default(),
            operation: Operation::new("artifact.yank_request"),
            resource: unresolved_resource("artifact"),
            attributes: attrs.clone(),
            request_assurance: effinterp_proto::RequestAssurance::Exact,
            modality: Modality::MustOnSuccess,
            realm: ExecutionRealm::Host,
            condition: None,
            execution: ExecutionNodeRef(0),
            provenance: vec![node],
        });
        arg_effect(
            builder,
            ctx,
            node,
            command as u32,
            "network.request",
            unresolved_resource("network"),
            attrs,
        );
        builder.declare_coverage(Domain::new("artifact"), CoverageLevel::Full);
        builder.declare_coverage(Domain::new("network"), CoverageLevel::Full);
    } else {
        let manifest = scanned
            .value_of(&["--manifest-path"])
            .map(|word| ctx.resolve_fs_word(word))
            .unwrap_or(ResourceExpr::Parameter {
                name: "cargo_workspace_manifest".into(),
            });
        arg_effect(
            builder,
            ctx,
            node,
            command as u32,
            "filesystem.read",
            manifest,
            program_input_attrs(),
        );
        let sources = ResourceExpr::Parameter {
            name: "cargo_selected_package_sources".into(),
        };
        arg_effect(
            builder,
            ctx,
            node,
            command as u32,
            "filesystem.read",
            sources.clone(),
            program_input_attrs(),
        );
        if verb == "fmt" {
            if !scanned.has(&["--check"]) {
                arg_effect(
                    builder,
                    ctx,
                    node,
                    command as u32,
                    "filesystem.write",
                    sources,
                    program_output_attrs(),
                );
            }
        } else if !scanned.has(&["--list", "-l"]) {
            if !scanned.has(&["--offline", "--frozen"]) {
                arg_effect(
                    builder,
                    ctx,
                    node,
                    command as u32,
                    "network.request",
                    unresolved_resource("network"),
                    Default::default(),
                );
                builder.declare_coverage(Domain::new("network"), CoverageLevel::Full);
            }
            let target = scanned
                .value_of(&["--target-dir"])
                .map(|word| ctx.resolve_fs_word(word))
                .or_else(|| {
                    ctx.environment_value("CARGO_TARGET_DIR")
                        .map(|value| match value {
                            ResourceExpr::Literal { value } => {
                                ctx.resolve_fs_word(&Word::literal(value))
                            }
                            value => value,
                        })
                })
                .unwrap_or(ResourceExpr::Parameter {
                    name: "cargo_workspace_target_dir".into(),
                });
            arg_effect(
                builder,
                ctx,
                node,
                command as u32,
                "filesystem.write",
                effinterp_proto::filesystem_path("package", Some(target), PathPlatform::Posix),
                program_output_attrs(),
            );
            if !scanned.has(&["--no-verify"]) {
                builder.boundary(Boundary {
                    reason: BoundaryReason::UNMODELED_HOOKS,
                    class: BoundaryClass::Unmodeled,
                    scope: BoundaryScope::Environment,
                    affected_resource: None,
                    callee: None,
                    domains: vec![Domain::new("process"), Domain::new("filesystem"), Domain::new("network")],
                    provenance: vec![node],
                    limit: None,
                    detail: Some("cargo package verifies the archive by compiling it, including dependency build scripts and proc macros".into()),
                });
            }
        }
    }
    builder.declare_coverage(Domain::new("filesystem"), CoverageLevel::Full);
    builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
    true
}
