use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain,
    ProvenanceRef,
};

use super::pip_install::{pip_install_arguments, pip_install_inputs};
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::artifact::{NpmSetting, npm_options};
use crate::models::common::{Attrs, arg_effect, program_output_attrs};
use crate::program_roles::package_manager::model_ecosystem;
use crate::value::unresolved_resource;
use crate::word::Word;

/// The registry and the literal package operands an install names, as the
/// `package_ecosystem` (`pypi` or `npm`) and `requested_packages` attributes
/// of its download: pip's requirements, and the packages npm, pnpm, Yarn and
/// Bun install or add. An operand Nah cannot read as a literal is left out;
/// consumers read each operand's spelling themselves.
fn requested_package_attrs(
    ctx: &InvocationCtx<'_>,
    mgr: &str,
    sub: &str,
    sub_index: usize,
) -> Attrs {
    let Some(ecosystem) = model_ecosystem(mgr) else {
        return Attrs::default();
    };
    let operands = if ecosystem == "pypi" {
        let Some(arguments) = pip_install_arguments(ctx, sub_index) else {
            return Attrs::default();
        };
        arguments
            .requirements
            .into_iter()
            .map(|(_, word)| word)
            .collect()
    } else if mgr == "npm" && matches!(sub, "install" | "i" | "add") {
        let parsed = crate::models::artifact::npm_options(ctx, 1);
        parsed
            .operands
            .iter()
            .filter(|index| **index != sub_index && !parsed.maybe_values.contains(*index))
            .filter_map(|index| ctx.argv[*index].as_literal())
            .collect()
    } else if mgr != "npm" && ecosystem == "npm" && matches!(sub, "add" | "a" | "install" | "i") {
        // Value-taking options of pnpm 12 `add`, Yarn 1 `add` and Bun 1.4
        // `add`/`install`; every other option takes none.
        const VALUE_OPTIONS: &[&str] = &[
            "-C",
            "-F",
            "-c",
            "--backend",
            "--ca",
            "--cache-dir",
            "--cafile",
            "--concurrent-scripts",
            "--config",
            "--cpu",
            "--cwd",
            "--dir",
            "--filter",
            "--linker",
            "--minimum-release-age",
            "--network-concurrency",
            "--network-timeout",
            "--omit",
            "--os",
            "--registry",
            "--workspace",
        ];
        let mut operands = Vec::new();
        let mut words = ctx.argv.iter().skip(sub_index + 1);
        while let Some(word) = words.next() {
            let Some(word) = word.as_literal() else {
                continue;
            };
            if word == "--" {
                operands.extend(words.by_ref().filter_map(Word::as_literal));
            } else if VALUE_OPTIONS.contains(&word) {
                words.next();
            } else if !word.starts_with('-') {
                operands.push(word);
            }
        }
        operands
    } else {
        return Attrs::default();
    };
    requested_package_attrs_from_operands(ecosystem, operands)
}

/// The `package_ecosystem` and `requested_packages` attributes of an
/// install's download, none when it names no literal operand.
pub(super) fn requested_package_attrs_from_operands(ecosystem: &str, operands: Vec<&str>) -> Attrs {
    if operands.is_empty() {
        return Attrs::default();
    }
    Attrs::from([
        (
            "package_ecosystem".to_owned(),
            AttrValue::String(ecosystem.to_owned()),
        ),
        (
            "requested_packages".to_owned(),
            AttrValue::List(
                operands
                    .into_iter()
                    .map(|operand: &str| AttrValue::String(operand.to_owned()))
                    .collect(),
            ),
        ),
    ])
}

/// The first Bun package operand after skipping option values, or zero when none is known.
pub(super) fn bun_package_operand_index(ctx: &InvocationCtx<'_>, sub_index: usize) -> u32 {
    // Value-taking options from Bun 1.4.2 add/install/remove --help.
    let mut words = ctx.argv.iter().enumerate().skip(sub_index + 1);
    while let Some((index, word)) = words.next() {
        let Some(word) = word.as_literal() else {
            return 0;
        };
        if word == "--" {
            return words.next().map_or(0, |(index, _)| index as u32);
        }
        if matches!(
            word,
            "-c" | "--config"
                | "--ca"
                | "--cafile"
                | "--cache-dir"
                | "--cwd"
                | "--backend"
                | "--registry"
                | "--concurrent-scripts"
                | "--network-concurrency"
                | "--omit"
                | "--linker"
                | "--minimum-release-age"
                | "--cpu"
                | "--os"
                | "-F"
                | "--filter"
        ) {
            words.next();
        } else if !word.starts_with('-') {
            return index as u32;
        }
    }
    0
}

/// Records a package install or removal without enumerating the paths or
/// dependency scripts it touches. The caller follows project hooks first.
pub(super) fn package_install_effects(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    mgr: &str,
    sub: &str,
    sub_index: usize,
    installs: bool,
) -> bool {
    let removes = matches!(
        sub,
        "remove" | "purge" | "uninstall" | "erase" | "autoremove"
    );
    if !installs && !removes {
        return false;
    }
    let effect_index = if mgr == "bun" {
        bun_package_operand_index(ctx, sub_index)
    } else {
        0
    };
    // Fetch from a repository (endpoint not statically known).
    arg_effect(
        builder,
        ctx,
        model_node,
        effect_index,
        "network.download",
        unresolved_resource("network"),
        if installs {
            requested_package_attrs(ctx, mgr, sub, sub_index)
        } else {
            Default::default()
        },
    );
    if model_ecosystem(mgr) == Some("pypi") && sub == "install" {
        pip_install_inputs(builder, ctx, model_node, sub_index);
    }
    let op = if removes && mgr != "bun" {
        "filesystem.delete"
    } else {
        "filesystem.write"
    };
    // Writes/removes go to system or library paths we cannot enumerate.
    arg_effect(
        builder,
        ctx,
        model_node,
        effect_index,
        op,
        if mgr == "bun" {
            crate::paths::filesystem_glob("dependency-tree", ctx.cwd_resource())
        } else {
            unresolved_resource("filesystem")
        },
        if op == "filesystem.write" && matches!(mgr, "npm" | "pnpm" | "yarn") {
            program_output_attrs()
        } else {
            Default::default()
        },
    );
    let npm_skips_scripts =
        mgr == "npm" && npm_options(ctx, 1).setting("ignore-scripts") == NpmSetting::Proven;
    builder.boundary(Boundary {
        reason: if npm_skips_scripts { BoundaryReason::MODEL_COVERAGE } else { BoundaryReason::PACKAGE_SCRIPTS },
        class: BoundaryClass::Unmodeled,
        scope: if npm_skips_scripts { BoundaryScope::Invocation } else { BoundaryScope::Environment },
        affected_resource: None,
        callee: None,
        domains: if mgr == "bun" { vec![Domain::new("filesystem"), Domain::new("network"), Domain::new("process")] } else { [
            "filesystem", "process", "environment", "network",
        ].iter()
        .map(|d| Domain::new(*d))
        .collect() },
        provenance: vec![model_node],
        limit: None,
        detail: if mgr == "bun" { None } else if npm_skips_scripts { Some(format!("{mgr} {sub} touches unenumerated paths")) } else { Some(format!(
            "{mgr} {sub} runs maintainer/setup scripts (arbitrary code) and writes unenumerated paths"
        )) },
    });
    if mgr == "bun" {
        builder.boundary(Boundary {
            reason: BoundaryReason::REVIEWED_COMMAND_SURFACE,
            class: BoundaryClass::Unmodeled,
            scope: BoundaryScope::Environment,
            affected_resource: None,
            callee: None,
            domains: vec![
                Domain::new("filesystem"),
                Domain::new("network"),
                Domain::new("process"),
            ],
            provenance: vec![model_node],
            limit: None,
            detail: Some("model covers a reviewed command surface".to_string()),
        });
    }
    builder.declare_coverage(Domain::new("network"), CoverageLevel::Partial);
    builder.declare_coverage(Domain::new("filesystem"), CoverageLevel::Partial);
    builder.declare_coverage(Domain::new("process"), CoverageLevel::Partial);
    true
}

/// Installing packages downloads them into a cache Nah does not observe and
/// runs their lifecycle scripts.
pub(super) fn package_runner_install(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    operand: u32,
    ignore_scripts: bool,
) {
    for (operation, family, attributes) in [
        ("network.download", "network", Attrs::default()),
        ("filesystem.write", "filesystem", program_output_attrs()),
    ] {
        arg_effect(
            builder,
            ctx,
            model_node,
            operand,
            operation,
            unresolved_resource(family),
            attributes,
        );
    }
    builder.boundary(Boundary {
        reason: if ignore_scripts {
            BoundaryReason::MODEL_COVERAGE
        } else {
            BoundaryReason::PACKAGE_SCRIPTS
        },
        class: BoundaryClass::Unmodeled,
        scope: if ignore_scripts {
            BoundaryScope::Invocation
        } else {
            BoundaryScope::Environment
        },
        affected_resource: None,
        callee: None,
        domains: ["filesystem", "network", "process"]
            .into_iter()
            .map(Domain::new)
            .collect(),
        provenance: vec![model_node],
        limit: None,
        detail: Some(
            if ignore_scripts {
                "installing the package writes unenumerated cache paths"
            } else {
                "installing the package runs its lifecycle scripts"
            }
            .to_string(),
        ),
    });
    for domain in ["filesystem", "network", "process"] {
        builder.declare_coverage(Domain::new(domain), CoverageLevel::Partial);
    }
}
