use effinterp_proto::{
    ArtifactEcosystem, ArtifactReference, AttrValue, BoundaryReason, BoundaryScope, CoverageLevel,
    Domain, ProvenanceRef, ResourceExpr,
};

use super::artifact_effects::{
    artifact_boundary, artifact_resource, artifact_scoped_boundary, literal_artifact_field,
    unresolved_artifact,
};
use super::artifact_options::artifact_options;
use super::npm_options::{npm_options, unrecognized_npm_options};
use crate::SourcePurpose;
use crate::builder::PlanBuilder;
use crate::exec::dispatch_program_name;
use crate::models::InvocationCtx;
use crate::models::common::{Attrs, arg_effect, reviewed_source_node};
use crate::nest::{SourceResolution, word_resource};
use crate::word::Word;

/// Model registry ownership changes only when the requested principal and action are known.
pub(super) fn registry_ownership_dispatch(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
) -> bool {
    let command = dispatch_program_name(&ctx.argv[0], ctx.os_dialect(builder)).unwrap_or("");
    if !matches!(command, "npm" | "cargo" | "gem" | "yarn" | "pnpm") {
        return false;
    }
    // rustup's `cargo +<toolchain>` selects the toolchain, not the subcommand.
    let toolchain = usize::from(
        command == "cargo"
            && ctx
                .argv
                .get(1)
                .and_then(Word::as_literal)
                .is_some_and(|word| word.starts_with('+')),
    );
    let mut changes = Vec::new();
    let mut registry = None;
    let mut registry_name = None;
    let mut registry_index = None;
    // Whether the package directory an omitted package name is read from is
    // the current one.
    let mut local = true;
    // An npm option this reading does not understand appeared.
    let mut unresolved = false;
    // A Cargo or RubyGems option this reading does not know.
    let mut unknown = Vec::new();
    let (package, invalid) = if matches!(command, "yarn" | "pnpm") {
        // Yarn Classic's `owner add|rm|remove <user> [<package>]`, which
        // reads an omitted package from package.json, and pnpm's
        // `owner add|rm <user> <package>` (pnpm 11; earlier releases hand
        // `owner` to npm, which also accepts `remove`).
        if !matches!(
            (command, ctx.argv.get(1).and_then(Word::as_literal)),
            (_, Some("owner")) | ("pnpm", Some("owners"))
        ) {
            return false;
        }
        let parsed = if command == "yarn" {
            artifact_options(
                ctx,
                2,
                &[
                    "--silent",
                    "-s",
                    "--verbose",
                    "--non-interactive",
                    "--no-progress",
                    "--help",
                    "--version",
                ],
                &[],
                &[("-h", "--help"), ("-v", "--version")],
            )
        } else {
            artifact_options(
                ctx,
                2,
                &["--silent", "-s", "--help"],
                &["--registry", "--otp"],
                &[("-h", "--help")],
            )
        };
        if parsed.boolean("--help") || parsed.boolean("--version") {
            return true;
        }
        if parsed.invalid {
            artifact_boundary(
                builder,
                node,
                &["artifact", "network"],
                BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                "a registry ownership option may take a value or change the request",
            );
            builder.argument_rejection(node, "the registry client may reject these options");
        }
        registry = parsed.values.get("--registry").map(word_resource);
        let action = parsed
            .operands
            .first()
            .and_then(|index| ctx.argv[*index].as_literal());
        if let Some(action @ ("add" | "rm" | "remove")) = action
            && let Some(&index) = parsed.operands.get(1)
        {
            changes.push((
                if action == "add" { "add" } else { "remove" },
                ctx.argv[index].clone(),
                index,
            ));
        }
        let operands = if command == "yarn" { 2..=3 } else { 3..=3 };
        (
            parsed.operands.get(2).copied(),
            !operands.contains(&parsed.operands.len()),
        )
    } else if command == "npm" {
        let parsed = npm_options(ctx, 1);
        let Some((subindex, _)) = parsed.select(ctx, 1, &["owner", "author"]) else {
            return false;
        };
        // A workspace change names each selected workspace's package, and
        // an option this reading does not understand may relocate it.
        local = !(parsed.selects_workspaces() || parsed.relocated(ctx) || parsed.unresolved);
        unresolved = parsed.unresolved;
        registry = parsed.value("registry").map(word_resource);
        let mut rest = 0;
        let mut package = None;
        if let Some((index, action)) =
            parsed.select(ctx, subindex + 1, &["add", "rm", "remove", "ls", "list"])
        {
            let operands: Vec<usize> = parsed
                .operands
                .iter()
                .copied()
                .filter(|operand| *operand > index)
                .collect();
            rest = operands
                .iter()
                .filter(|operand| !parsed.maybe_value(**operand))
                .count();
            if action != "ls"
                && action != "list"
                && let Some(&user) = operands.first()
            {
                changes.push((
                    if action == "add" { "add" } else { "remove" },
                    ctx.argv[user].clone(),
                    user,
                ));
            }
            package = operands.get(1).copied();
        }
        (
            package,
            parsed.prints_only() || (!(1..=2).contains(&rest) && !parsed.unresolved),
        )
    } else {
        // Options this reading does not know keep the change the other words
        // state, read as taking no value, before `owner` as after it. Help
        // and version, which both tools document, select no subcommand.
        let unknown_before = ctx.argv[1 + toolchain..]
            .iter()
            .take_while(|word| {
                word.as_literal().is_some_and(|text| {
                    text.starts_with('-') && text != "--" && !help_or_version(command, text)
                })
            })
            .count();
        let subcommand = 1 + toolchain + unknown_before;
        if ctx.argv.get(subcommand).and_then(Word::as_literal) != Some("owner") {
            return false;
        }
        unknown.extend(
            (1 + toolchain..subcommand).map(|index| (index as u32, ctx.argv[index].render_raw())),
        );
        let mut package = None;
        let mut invalid = false;
        let mut index = subcommand + 1;
        let mut positional = false;
        while index < ctx.argv.len() {
            let Some(text) = ctx.argv[index].as_literal() else {
                invalid = true;
                break;
            };
            if !positional && text == "--" {
                positional = true;
            } else if !positional && text.starts_with('-') {
                let (key, attached) = if let Some((key, value)) = text.split_once('=') {
                    (key, Some(value))
                } else if (text.starts_with("-a") || text.starts_with("-r"))
                    && !text.starts_with("--")
                    && text.len() > 2
                {
                    (&text[..2], Some(&text[2..]))
                } else {
                    (text, None)
                };
                // `-h, --help` prints the command's help and changes nothing.
                if matches!(key, "-h" | "--help") {
                    return true;
                }
                let action = match key {
                    "-a" | "--add" => Some("add"),
                    "-r" | "--remove" => Some("remove"),
                    _ => None,
                };
                let takes_value = action.is_some()
                    || match command {
                        "cargo" => matches!(key, "--registry" | "--index" | "--token"),
                        "gem" => matches!(key, "--host" | "--key" | "--otp"),
                        _ => false,
                    };
                if !takes_value {
                    unknown.push((index as u32, text.to_string()));
                    index += 1;
                    continue;
                }
                let option_index = index;
                let value = if let Some(value) = attached {
                    Word::literal(value)
                } else {
                    index += 1;
                    ctx.argv
                        .get(index)
                        .cloned()
                        .unwrap_or_else(|| Word::literal(""))
                };
                if value
                    .as_literal()
                    .is_none_or(|value| value.is_empty() || value.starts_with('-'))
                {
                    invalid = true;
                }
                match key {
                    "--host" => registry = Some(word_resource(&value)),
                    "--registry" => registry_name = value.as_literal().map(str::to_string),
                    "--index" => registry_index = value.as_literal().map(str::to_string),
                    _ => {}
                }
                if let Some(action) = action {
                    changes.push((action, value, option_index));
                }
            } else if package.replace(index).is_some() {
                invalid = true;
            }
            index += 1;
        }
        (package, invalid || (command == "gem" && package.is_none()))
    };
    let node = reviewed_source_node(
        builder,
        ctx,
        node,
        "package/owner@2026-09:https://docs.npmjs.com/cli/v11/commands/npm-owner/;https://doc.rust-lang.org/cargo/commands/cargo-owner.html;https://guides.rubygems.org/command-reference/#gem-owner;https://classic.yarnpkg.com/en/docs/cli/owner;https://github.com/pnpm/pnpm/blob/main/registry-access/commands/src/owner.ts;https://rust-lang.github.io/rustup/overrides.html#toolchain-override-shorthand",
    );
    if invalid
        || changes.is_empty()
        || changes
            .iter()
            .any(|(_, user, _)| user.as_literal().is_none_or(str::is_empty))
    {
        artifact_boundary(
            builder,
            node,
            &["artifact", "network"],
            BoundaryReason::MODEL_COVERAGE,
            "registry ownership arguments or operation are unsupported",
        );
        return true;
    }
    if unresolved {
        unrecognized_npm_options(builder, node);
    }
    if !unknown.is_empty() {
        crate::models::common::unrecognized_arguments_boundary(
            builder,
            node,
            &["artifact", "network"],
            &unknown,
        );
        builder.argument_rejection(node, "the registry client may reject these options");
    }
    let mut name = package
        .map(|index| word_resource(&ctx.argv[index]))
        .unwrap_or_else(unresolved_artifact);
    if package.is_none() && local && matches!(command, "npm" | "yarn") {
        arg_effect(
            builder,
            ctx,
            node,
            1,
            "filesystem.read",
            ctx.resolve_fs_word(&Word::literal("package.json")),
            Attrs::new(),
        );
        if let SourceResolution::Source { source, .. } =
            ctx.resolve_source_operand(builder, "package.json", SourcePurpose::InvocationInput)
            && let Ok(manifest) = serde_json::from_str::<serde_json::Value>(&source)
            && let Some(value) = manifest
                .get("name")
                .and_then(|name| name.as_str())
                .filter(|name| !name.is_empty())
        {
            name = literal_artifact_field(value);
        }
    }
    let endpoint = registry.unwrap_or_else(|| {
        if command == "npm" {
            ctx.environment_value("npm_config_registry")
                .unwrap_or_else(unresolved_artifact)
        } else {
            unresolved_artifact()
        }
    });
    // npm's scope registry can override its generic registry setting.
    let endpoint = if command != "cargo"
        && command != "gem"
        && matches!(&name, ResourceExpr::Literal { value } if value.starts_with('@'))
    {
        unresolved_artifact()
    } else {
        endpoint
    };
    for (action, user, index) in changes {
        let mut attrs = Attrs::new();
        attrs.insert("package_manager".into(), AttrValue::String(command.into()));
        attrs.insert("action".into(), AttrValue::String(action.into()));
        attrs.insert("active".into(), AttrValue::Bool(true));
        attrs.insert("dry_run".into(), AttrValue::Bool(false));
        attrs.insert("scope".into(), AttrValue::String("whole".into()));
        if let ResourceExpr::Literal { value } = &endpoint {
            attrs.insert("registry".into(), AttrValue::String(value.clone()));
        }
        if let Some(value) = &registry_name {
            attrs.insert("registry_name".into(), AttrValue::String(value.clone()));
        }
        if let Some(value) = &registry_index {
            attrs.insert("registry_index".into(), AttrValue::String(value.clone()));
        }
        attrs.insert(
            "principal".into(),
            AttrValue::String(user.as_literal().unwrap().into()),
        );
        if let ResourceExpr::Literal { value } = &name {
            attrs.insert("package".into(), AttrValue::String(value.clone()));
        }
        arg_effect(
            builder,
            ctx,
            node,
            index as u32,
            "artifact.owner_change",
            if matches!(command, "npm" | "yarn" | "pnpm") {
                artifact_resource(
                    ArtifactEcosystem::Npm,
                    endpoint.clone(),
                    name.clone(),
                    ArtifactReference::Whole {},
                )
            } else {
                unresolved_artifact()
            },
            attrs,
        );
    }
    builder.declare_coverage(Domain::new("artifact"), CoverageLevel::Full);
    let (reason, scope) = if matches!(name, ResourceExpr::Literal { .. }) {
        (
            BoundaryReason::ENVIRONMENT_CONFIGURATION,
            BoundaryScope::Environment,
        )
    } else {
        (BoundaryReason::MODEL_COVERAGE, BoundaryScope::Invocation)
    };
    artifact_scoped_boundary(
        builder,
        node,
        &["artifact", "filesystem", "network"],
        reason,
        scope,
        "registry ownership target configuration and authentication are unresolved",
    );
    true
}

/// Top-level help and version spellings Cargo and RubyGems document.
fn help_or_version(command: &str, text: &str) -> bool {
    match command {
        "cargo" => matches!(text, "-h" | "--help" | "-V" | "--version"),
        _ => matches!(text, "-h" | "--help" | "-v" | "--version"),
    }
}
