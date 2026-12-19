use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain,
    PathPlatform, ProvenanceKind, ProvenanceRef, ResourceExpr,
};

use crate::SourcePurpose;
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::args::{self, FlagSpec};
use crate::models::build::target_source::unresolved_build_target;
use crate::models::common::{arg_effect, arg_node, program_input_attrs, program_output_attrs};
use crate::models::pkgmgr::requested_package_attrs;
use crate::value::unresolved_resource;
use crate::word::Word;

use super::cargo_subcommand;

/// Only Cargo uninstall resolves package selectors through the selected install root's registry.
pub(super) fn cargo_install_dispatch(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
) -> bool {
    let Some(selected) = cargo_subcommand(ctx.argv) else {
        return false;
    };
    let command = selected.index;
    let Some(verb @ ("install" | "uninstall")) = ctx.argv.get(command).and_then(Word::as_literal)
    else {
        return false;
    };
    let install = verb == "install";
    let spec = FlagSpec {
        allow_abbreviation: false,
        // `cargo install --help` and `cargo uninstall --help` (Cargo 1.8x).
        value_flags: if install {
            &[
                "--root",
                "--path",
                "--bin",
                "--example",
                "--version",
                "--vers",
                "--git",
                "--branch",
                "--tag",
                "--rev",
                "--registry",
                "--index",
                "-F",
                "--features",
                "-j",
                "--jobs",
                "--target",
                "--target-dir",
                "--profile",
                "--message-format",
                "--color",
                "--config",
                "-Z",
            ]
        } else {
            &[
                "--root",
                "--bin",
                "--package",
                "-p",
                "--color",
                "--config",
                "-Z",
            ]
        },
        known_flags: if install {
            &[
                "-h",
                "--help",
                "--list",
                "-q",
                "--quiet",
                "-v",
                "--verbose",
                "--locked",
                "--frozen",
                "--offline",
                "-f",
                "--force",
                "--no-track",
                "-n",
                "--dry-run",
                "--bins",
                "--examples",
                "--all-features",
                "--no-default-features",
                "--debug",
                "--keep-going",
                "--ignore-rust-version",
                "--timings",
            ]
        } else {
            &[
                "-h",
                "--help",
                "-q",
                "--quiet",
                "-v",
                "--verbose",
                "--locked",
                "--frozen",
                "--offline",
            ]
        },
    };
    let scanned = args::scan_with_value_indices(&ctx.argv[command..], &spec, true);
    let rejected_uninstall_flag = |(index, name): &(u32, String)| {
        name.starts_with("--")
            && name != "--example"
            && ctx.argv[command + *index as usize].as_literal().is_some()
    };
    if !install
        && (selected.rejected_long || scanned.unknown_flags.iter().any(rejected_uninstall_flag))
    {
        builder.argument_rejection(model_node, "Cargo may reject an uninstall option");
    }
    // A detached word may be an option value or a package selector that
    // restricts an explicit --bin selection.
    let ambiguous_binary_package = scanned.has(&["--bin"])
        && scanned.unknown_flags.iter().any(|(index, _)| {
            !ctx.argv[command + *index as usize]
                .literal_prefix()
                .contains('=')
                && scanned
                    .operands
                    .iter()
                    .any(|(operand, _)| *operand == *index + 1)
        });
    let unknown_options = selected.uncertain
        || install && selected.rejected_long
        || ambiguous_binary_package
        || scanned
            .unknown_flags
            .iter()
            .any(|flag| install || !rejected_uninstall_flag(flag));
    if unknown_options || selected.rejected_long || !scanned.unknown_flags.is_empty() {
        unresolved_build_target(
            builder,
            model_node,
            "cargo install/uninstall option is not modeled",
        );
    }
    if ctx.argv[command + 1..].iter().any(|word| {
        word.as_literal().is_none_or(|value| {
            value
                .split_once('=')
                .is_some_and(|(key, _)| spec.known_flags.contains(&key))
        })
    }) || scanned.flags.iter().any(|flag| {
        spec.value_flags.contains(&flag.name)
            && flag
                .value
                .as_ref()
                .and_then(Word::as_literal)
                .is_none_or(|value| value.is_empty() || value.starts_with('-'))
    }) || ["--root", "--path"]
        .iter()
        .any(|name| scanned.values_of(&[name]).len() > 1)
    {
        unresolved_build_target(
            builder,
            model_node,
            "cargo install/uninstall options or selectors are not statically supported",
        );
        return true;
    }
    if scanned.has(&["-h", "--help", "--list"]) {
        return true;
    }
    let dry_run = scanned.has(&["-n", "--dry-run"]);
    if install && scanned.operands.is_empty() && !scanned.has(&["--path", "--git"]) {
        unresolved_build_target(
            builder,
            model_node,
            "cargo install package or path source is not explicit",
        );
        return true;
    }
    // An example installs into the same directory under its own name.
    let bins = scanned.values_of(&["--bin", "--example"]);
    if bins.iter().any(|(_, word)| {
        word.as_literal().is_none_or(|name| {
            name == "." || name == ".." || name.contains(['/', '\\', '*', '?', '[', ']'])
        })
    }) {
        unresolved_build_target(
            builder,
            model_node,
            "cargo binary selector is not a literal executable name",
        );
        return true;
    }
    // Cargo finds its home under the user's home directory: `HOME`, or on
    // Windows `USERPROFILE`, which is where Windows keeps it.
    let mut root = if ctx.nest.path_platform == PathPlatform::Windows {
        match ctx.environment_value("USERPROFILE") {
            Some(ResourceExpr::Literal { value }) => {
                ctx.resolve_fs_word(&Word::literal(format!("{value}\\.cargo")))
            }
            home => ResourceExpr::Join {
                parts: vec![
                    home.unwrap_or(ResourceExpr::Environment {
                        name: "USERPROFILE".into(),
                    }),
                    ResourceExpr::Literal {
                        value: "\\.cargo".into(),
                    },
                ],
            },
        }
    } else {
        ResourceExpr::Join {
            parts: vec![
                ctx.environment_value("HOME")
                    .unwrap_or(ResourceExpr::Environment {
                        name: "HOME".into(),
                    }),
                ResourceExpr::Literal {
                    value: "/.cargo".into(),
                },
            ],
        }
    };
    // Whether a `--config` may still choose the root once `CARGO_INSTALL_ROOT`
    // and `--root`, which Cargo prefers to it, are applied.
    let mut config_root = selected.configured || scanned.value_of(&["--config"]).is_some();
    for name in ["CARGO_HOME", "CARGO_INSTALL_ROOT"] {
        // A `--config` may set `install.root`, which Cargo prefers to
        // `CARGO_HOME` and yields to `CARGO_INSTALL_ROOT` and `--root`.
        if name == "CARGO_INSTALL_ROOT" && config_root {
            root = ResourceExpr::Union {
                alternatives: vec![unresolved_resource("filesystem"), root],
            };
        }
        root = match ctx.environment_value(name) {
            Some(ResourceExpr::Literal { value }) => ctx.resolve_fs_word(&Word::literal(value)),
            Some(value) => value,
            None if !ctx.tracks_host_context_environment()
                && !ctx.nest.environment_is_closed()
                && !ctx.nest.current_environment_unsets().contains(name) =>
            {
                ResourceExpr::Union {
                    alternatives: vec![ResourceExpr::Environment { name: name.into() }, root],
                }
            }
            None => root,
        };
        if name == "CARGO_INSTALL_ROOT" && ctx.environment_value(name).is_some() {
            config_root = false;
        }
    }
    if let Some(word) = scanned.value_of(&["--root"]) {
        root = ctx.resolve_fs_word(word);
        config_root = false;
    }
    let directory =
        effinterp_proto::filesystem_path("bin", Some(root.clone()), PathPlatform::Posix);
    let mut selectors = bins.clone();
    let selection = if !bins.is_empty() {
        "named"
    } else if scanned.has(&["--path"]) {
        selectors = scanned.values_of(&["--path"]);
        "manifest_binaries"
    } else {
        selectors = scanned.operands.clone();
        selectors.extend(scanned.values_of(&["--package", "-p"]));
        "package_binaries"
    };
    // An omitted package is selected from metadata, never from the directory name.
    if selectors.is_empty() {
        selectors.push((0, &ctx.argv[command]));
    }
    // Only a package selector can be looked up in the install root's registry;
    // a `--bin` name is already exact and a `--path` manifest is not named here.
    let registry_path = (!install && selection == "package_binaries")
        .then(|| {
            match effinterp_proto::filesystem_path(
                ".crates2.json",
                Some(root.clone()),
                PathPlatform::Posix,
            ) {
                ResourceExpr::Concrete {
                    identity: effinterp_proto::ResourceIdentity::FsPath { path },
                } => Some(path),
                _ => None,
            }
        })
        .flatten();
    let registry = registry_path
        .as_deref()
        .and_then(|path| cargo_install_registry(builder, ctx, path));
    let mut provenance = vec![model_node];
    for index in 1..ctx.argv.len() {
        provenance.push(arg_node(builder, ctx, index as u32));
    }
    if let Some((registry_node, _)) = &registry {
        provenance.push(*registry_node);
    }
    let node = builder.node(ProvenanceKind::ModelApplication {
        model: "cargo/install-uninstall@1:https://doc.rust-lang.org/cargo/commands/cargo-install.html;https://doc.rust-lang.org/cargo/commands/cargo-uninstall.html".into(),
    }, &provenance);
    let operation = if install {
        "filesystem.write"
    } else {
        "filesystem.delete"
    };
    if let Some((index, path)) = scanned.values_of(&["--path"]).first() {
        let manifest = effinterp_proto::filesystem_path(
            "Cargo.toml",
            Some(ctx.resolve_fs_word(path)),
            PathPlatform::Posix,
        );
        if install && !dry_run {
            crate::models::build::unread_project_input(
                builder,
                ctx,
                node,
                command as u32 + index,
                manifest.clone(),
            );
        }
        arg_effect(
            builder,
            ctx,
            node,
            command as u32 + index,
            "filesystem.read",
            manifest.clone(),
            program_input_attrs(),
        );
        if bins.is_empty() {
            let manifest_path = format!(
                "{}/Cargo.toml",
                path.as_literal().unwrap().trim_end_matches('/')
            );
            let observed = crate::paths::join_source_path(ctx.runtime_cwd, &manifest_path)
                .is_some_and(|path| {
                    match ctx.nest.observe_source_search(
                        builder,
                        &[path],
                        SourcePurpose::DependencySource,
                    ) {
                        crate::nest::SourceSearchObservation::Found { .. } => true,
                        crate::nest::SourceSearchObservation::Refused(
                            crate::SourceRefusal::Limit { limit },
                        ) => {
                            builder.note_saturated(limit);
                            false
                        }
                        _ => false,
                    }
                });
            builder.boundary(Boundary {
                reason: if observed { BoundaryReason::UNRESOLVED_BUILD_TARGET } else { BoundaryReason::OBSERVATION_UNAVAILABLE },
                class: BoundaryClass::Unresolved,
                scope: BoundaryScope::Invocation,
                affected_resource: Some(manifest),
                callee: None,
                domains: vec![Domain::new("filesystem")],
                provenance: vec![node],
                limit: None,
                detail: Some(if observed {
                    "cargo install manifest is observed, but manifest target and source-tree discovery is not modeled".into()
                } else {
                    "cargo install target discovery requires the selected Cargo.toml and its auto-discovered binary source paths; supply manifest and source-tree observations".into()
                }),
            });
        }
        arg_effect(
            builder,
            ctx,
            node,
            command as u32 + index,
            "filesystem.read",
            ctx.resolve_fs_word(path),
            {
                let mut attrs = program_input_attrs();
                attrs.insert(
                    "selection".into(),
                    AttrValue::String("package_sources".into()),
                );
                attrs
            },
        );
    }
    if install {
        builder.boundary(Boundary {
            reason: BoundaryReason::UNMODELED_HOOKS,
            class: BoundaryClass::Unmodeled,
            scope: BoundaryScope::Environment,
            affected_resource: None,
            callee: None,
            domains: vec![Domain::new("process"), Domain::new("filesystem"), Domain::new("network")],
            provenance: vec![node],
            limit: None,
            detail: Some("cargo install dependency resolution, compiler, build scripts and proc macros are not modeled; dry-run performs checks without installing binaries".into()),
        });
    }
    if dry_run {
        return true;
    }
    let mut unrecorded = false;
    let mut mutates = false;
    if config_root && !install {
        unresolved_build_target(
            builder,
            node,
            "cargo --config may set the install root the uninstall removes from",
        );
    }
    let mut requested = Vec::new();
    for (index, word) in selectors {
        // Under a root a `--config` may move, or behind an option the model
        // does not read, an uninstall names no binary it removes; it still
        // reads the registry for what it was asked.
        if (config_root || unknown_options) && !install {
            if index != 0 {
                requested.push((index, word));
            }
            continue;
        }
        // Outer None: no registry, or a selector it cannot be keyed on. Inner
        // None: the registry records no binaries for that package.
        let recorded = registry
            .as_ref()
            .zip(package_selector_name(index, word))
            .and_then(|((_, packages), name)| match packages.get(&name) {
                Some(Some(bins)) => Some(Some(bins)),
                Some(None) => None,
                None => Some(None),
            });
        if let Some(Some(recorded)) = recorded {
            for bin in recorded {
                mutates = true;
                let mut attrs = std::collections::BTreeMap::from([
                    (
                        "selection".into(),
                        AttrValue::String("installed_binaries".into()),
                    ),
                    ("package_manager".into(), AttrValue::String("cargo".into())),
                ]);
                if install {
                    attrs.insert(
                        "package".into(),
                        AttrValue::String(word.as_literal().unwrap().into()),
                    );
                } else {
                    attrs.extend(requested_package_attrs(word.as_literal()));
                }
                arg_effect(
                    builder,
                    ctx,
                    node,
                    command as u32 + index,
                    operation,
                    effinterp_proto::filesystem_path(
                        bin,
                        Some(directory.clone()),
                        PathPlatform::Posix,
                    ),
                    attrs,
                );
            }
            continue;
        }
        // An uninstall of a package the registry does not record removes
        // nothing: Cargo refuses it. A fresh install still declares binaries.
        if matches!(recorded, Some(None)) && !install {
            requested.push((index, word));
            continue;
        }
        unrecorded = true;
        mutates = true;
        let mut attrs = std::collections::BTreeMap::from([
            ("selection".into(), AttrValue::String(selection.into())),
            ("package_manager".into(), AttrValue::String("cargo".into())),
        ]);
        if install {
            attrs.extend(program_output_attrs());
        }
        let resource = if !bins.is_empty() {
            // The name is stated apart from the path, which a computed root
            // leaves unresolved.
            attrs.insert(
                "binary".into(),
                AttrValue::String(word.as_literal().unwrap().into()),
            );
            effinterp_proto::filesystem_path(
                word.as_literal().unwrap(),
                Some(directory.clone()),
                PathPlatform::Posix,
            )
        } else {
            if index != 0 {
                if install {
                    let key = if selection == "manifest_binaries" {
                        "source_path"
                    } else {
                        "package"
                    };
                    attrs.insert(
                        key.into(),
                        AttrValue::String(word.as_literal().unwrap().into()),
                    );
                } else {
                    attrs.extend(requested_package_attrs(word.as_literal()));
                }
            }
            directory.clone()
        };
        arg_effect(
            builder,
            ctx,
            node,
            command as u32 + index,
            operation,
            resource,
            attrs,
        );
    }
    // The registry read states each package or binary the uninstall was asked
    // to remove where Cargo refuses it or the root is unknown.
    for (index, word) in requested {
        arg_effect(
            builder,
            ctx,
            node,
            command as u32 + index,
            "filesystem.read",
            effinterp_proto::filesystem_path(
                ".crates2.json",
                Some(root.clone()),
                PathPlatform::Posix,
            ),
            {
                let mut attrs = program_input_attrs();
                attrs.extend([
                    ("selection".into(), AttrValue::String("requested".into())),
                    ("package_manager".into(), AttrValue::String("cargo".into())),
                ]);
                if bins.is_empty() {
                    attrs.extend(requested_package_attrs(word.as_literal()));
                } else {
                    attrs.insert(
                        "binary".into(),
                        AttrValue::String(word.as_literal().unwrap().into()),
                    );
                }
                attrs
            },
        );
    }
    for file in [".crates.toml", ".crates2.json"] {
        let resource =
            effinterp_proto::filesystem_path(file, Some(root.clone()), PathPlatform::Posix);
        arg_effect(
            builder,
            ctx,
            node,
            command as u32,
            "filesystem.read",
            resource.clone(),
            program_input_attrs(),
        );
        if mutates {
            arg_effect(
                builder,
                ctx,
                node,
                command as u32,
                "filesystem.write",
                resource,
                program_output_attrs(),
            );
        }
    }
    if unrecorded && bins.is_empty() && selection == "package_binaries" {
        let resource = if install {
            None
        } else {
            Some(effinterp_proto::filesystem_path(
                ".crates2.json",
                Some(root),
                PathPlatform::Posix,
            ))
        };
        builder.boundary(Boundary {
            reason: BoundaryReason::OBSERVATION_UNAVAILABLE,
            class: BoundaryClass::Unresolved,
            scope: BoundaryScope::Invocation,
            affected_resource: resource,
            callee: None,
            domains: vec![Domain::new("filesystem")],
            provenance: vec![node],
            limit: None,
            detail: Some(if install {
                "cargo install requires the selected package's current manifest and binary source paths; prior installed binaries do not determine a new build".into()
            } else {
                format!("{} is not observed or does not uniquely resolve the package selector; supply the selected install root's package-to-binary metadata", registry_path.as_deref().unwrap_or(".crates2.json"))
            }),
        });
    }
    builder.declare_coverage(Domain::new("filesystem"), CoverageLevel::Full);
    builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
    true
}

/// Bare names and exact versions can be keyed on the installation metadata.
/// Partial versions and source-qualified selectors require Cargo's package-ID resolver.
fn package_selector_name(index: u32, word: &Word) -> Option<String> {
    if index == 0 {
        return None;
    }
    let value = word.as_literal()?;
    let name = value.split_once('@').map_or(value, |(name, _)| name);
    if let Some((_, version)) = value.split_once('@') {
        let core = version.split(['-', '+']).next()?;
        if core.split('.').count() != 3 || core.split('.').any(|part| part.parse::<u64>().is_err())
        {
            return None;
        }
    }
    (!name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'))
    .then(|| value.to_string())
}

/// The binaries the install registry records for each package; none when it
/// records that package twice, or without a binary list.
type InstalledBins = std::collections::BTreeMap<String, Option<Vec<String>>>;

/// Cargo records every package it installed under an install root in that
/// root's `.crates2.json`, including the binaries it placed in `bin`.
/// `cargo uninstall` removes exactly those. Returns the observed registry's
/// provenance and, per package, its recorded binaries; a package recorded
/// twice, or without a binary list, has none that can be selected.
fn cargo_install_registry(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    path: &str,
) -> Option<(ProvenanceRef, InstalledBins)> {
    use crate::nest::SourceSearchObservation;

    if !builder.is_host_realm() {
        return None;
    }
    let bytes = match ctx.nest.observe_source_search(
        builder,
        &[(crate::SourceNamespace::Host, path.to_string())],
        SourcePurpose::DependencySource,
    ) {
        SourceSearchObservation::Found { bytes, .. } => bytes,
        SourceSearchObservation::Refused(crate::SourceRefusal::Limit { limit }) => {
            builder.note_saturated(limit);
            return None;
        }
        _ => return None,
    };
    let source = std::str::from_utf8(&bytes).ok()?;
    if !builder.budget().try_charge_steps(source.len() as u64) {
        builder.note_saturated("max_analysis_steps");
        return None;
    }
    let document = serde_json::from_str::<serde_json::Value>(source).ok()?;
    let installs = document.get("installs")?.as_object()?;
    let mut packages = InstalledBins::new();
    for (key, entry) in installs {
        // An install key is "<name> <version> (<source>)".
        let name = key.split_once(' ').map_or(key.as_str(), |(name, _)| name);
        if name.is_empty() {
            continue;
        }
        let bins = entry
            .get("bins")
            .and_then(serde_json::Value::as_array)
            .and_then(|bins| {
                bins.iter()
                    .map(|bin| bin.as_str().map(str::to_string))
                    .collect::<Option<Vec<_>>>()
            });
        for selector in std::iter::once(name.to_string()).chain(
            key.split_whitespace()
                .nth(1)
                .map(|version| format!("{name}@{version}")),
        ) {
            packages
                .entry(selector)
                .and_modify(|recorded| *recorded = None)
                .or_insert_with(|| bins.clone());
        }
    }
    let node = builder.node(
        ProvenanceKind::SourceInput {
            path: path.to_string(),
            digest: effinterp_proto::content_digest(&bytes),
        },
        &[],
    );
    Some((node, packages))
}
