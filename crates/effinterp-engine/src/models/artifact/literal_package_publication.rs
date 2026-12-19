use std::collections::BTreeMap;

use effinterp_proto::{
    ArtifactEcosystem, ArtifactReference, AttrValue, Boundary, BoundaryClass, BoundaryReason,
    BoundaryScope, CoverageLevel, Domain, Effect, ExecutionNodeRef, ExecutionRealm, Modality,
    Operation, ProvenanceKind, ProvenanceRef,
};

use super::artifact_effects::{
    artifact_boundary, artifact_environment_boundary, artifact_resource, emit_artifact_mutation,
    literal_artifact_field, unresolved_artifact,
};
use super::npm_publication::exact_npm_version;
use super::package_metadata::package_metadata;
use super::registry_ownership::registry_ownership_dispatch;
use crate::builder::PlanBuilder;
use crate::exec::dispatch_program_name;
use crate::models::args::{self, FlagSpec};
use crate::models::build::cargo_subcommand;
use crate::models::common::unrecognized_arguments_boundary;
use crate::models::common::{Attrs, arg_effect, arg_node, reviewed_source_node};
use crate::models::pkgmgr::pnpm_boolean_option;
use crate::models::{CommandModel, InvocationCtx, ModelCausalBinding};
use crate::program_roles::package_manager::ecosystem;
use crate::value::unresolved_resource;
use crate::word::Word;

struct PackagePublicationOwner {
    owner: Box<dyn CommandModel>,
}

/// What RubyGems runs for an argv: a publication command, or its help or
/// version, which it prints instead of running a command.
enum GemHead {
    Command(usize, Vec<(u32, String)>),
    Information,
}

/// RubyGems reads global configuration and display options before choosing
/// a command. In the yank command itself, `-v` is the version to remove.
fn gem_publication_head(argv: &[Word]) -> Option<GemHead> {
    let mut index = 1;
    let mut unknown = Vec::new();
    while let Some(word) = argv.get(index).and_then(Word::as_literal) {
        match word {
            "push" | "yank" => return Some(GemHead::Command(index, unknown)),
            "-h" | "--help" | "-v" | "--version" => return Some(GemHead::Information),
            "--" => return None,
            "--config-file" => index += 1,
            "-V" | "--verbose" | "--no-verbose" | "-q" | "--quiet" | "--silent" | "--backtrace"
            | "--debug" | "--norc" => {}
            _ if word.starts_with("--config-file=") => {}
            _ if word.starts_with('-') => unknown.push((index as u32, word.to_owned())),
            _ => return None,
        }
        index += 1;
    }
    None
}

fn publication_head(command: &str, argv: &[Word]) -> Option<(usize, Vec<(u32, String)>)> {
    let (verbs, values): (&[&str], &[&str]) = match command {
        "twine" => (&["upload"], &[]),
        "uv" => (
            &["publish"],
            &[
                "--color",
                "--cache-dir",
                "--config-file",
                "--directory",
                "--project",
                "--allow-insecure-host",
                "--trusted-host",
            ],
        ),
        "poetry" => (&["publish"], &["--directory", "--project", "-C", "-P"]),
        "hatch" => (
            &["publish"],
            &[
                "--data-dir",
                "--cache-dir",
                "--config",
                "-e",
                "--env",
                "-p",
                "--project",
            ],
        ),
        "flit" => (&["publish"], &["-f", "--ini-file"]),
        "dotnet" => (&["nuget", "push"], &[]),
        "nuget" => (&["push"], &[]),
        _ => return None,
    };
    let mut remaining = verbs;
    let mut unknown = Vec::new();
    let mut index = 1;
    while let Some(word) = argv.get(index).and_then(Word::as_literal) {
        if word == remaining[0] || command == "nuget" && word.eq_ignore_ascii_case(remaining[0]) {
            remaining = &remaining[1..];
            if remaining.is_empty() {
                return Some((index + 1, unknown));
            }
        } else if publication_help(command, word)
            || command != "nuget" && word == "--"
            || word == "--version" && command != "nuget" && remaining == verbs
            || matches!(command, "uv" | "flit" | "poetry") && word == "-V"
            || command == "dotnet"
                && remaining == verbs
                && matches!(word, "--info" | "--list-sdks" | "--list-runtimes")
        {
            return None;
        } else if values.contains(&word) {
            if argv.get(index + 1).is_none_or(|value| {
                command != "hatch"
                    && value
                        .as_literal()
                        .is_some_and(|value| value.starts_with('-'))
            }) {
                unknown.push((index as u32, word.to_owned()));
            } else {
                index += 1;
            }
        } else if !word.starts_with('-') || word == "-" {
            return None;
        } else if !values.iter().any(|name| {
            word.strip_prefix(name).is_some_and(|suffix| {
                suffix.starts_with('=') || name.len() == 2 && !suffix.is_empty()
            })
        }) && !match command {
            "uv" => matches!(
                word,
                "-q" | "--quiet"
                    | "-v"
                    | "--verbose"
                    | "--offline"
                    | "-n"
                    | "--no-cache"
                    | "--no-cache-dir"
                    | "--no-config"
                    | "--no-progress"
                    | "--system-certs"
            ),
            "poetry" => matches!(
                word,
                "-n" | "--no-interaction"
                    | "-q"
                    | "--quiet"
                    | "-v"
                    | "-vv"
                    | "-vvv"
                    | "--verbose"
                    | "--ansi"
                    | "--no-ansi"
                    | "--no-plugins"
                    | "--no-cache"
            ),
            "hatch" => matches!(
                word,
                "-q" | "--quiet"
                    | "-v"
                    | "--verbose"
                    | "--color"
                    | "--no-color"
                    | "--interactive"
                    | "--no-interactive"
            ),
            "flit" => word == "--debug",
            "twine" => word == "--no-color",
            "nuget" => word.eq_ignore_ascii_case("-utf8"),
            _ => false,
        } {
            unknown.push((index as u32, word.to_owned()));
        }
        index += 1;
    }
    None
}

fn publication_help(command: &str, word: &str) -> bool {
    match command {
        "nuget" => false,
        _ => matches!(word, "-h" | "--help") || command == "dotnet" && word == "-?",
    }
}

/// NuGet resolves exact spellings first, then unique prefixes of option
/// properties or their aliases. Both names of one property count once.
fn nuget_option<'a>(word: &str, options: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    let name = word.trim_end_matches('-');
    if !name.starts_with('-') || name.len() < 2 {
        return None;
    }
    let mut prefix = None;
    let mut ambiguous = false;
    for option in options {
        let alias = match option {
            "-Source" => "-src",
            "-Help" => "-?",
            _ => option,
        };
        if name.eq_ignore_ascii_case(option) || name.eq_ignore_ascii_case(alias) {
            return Some(option);
        }
        if [option, alias].into_iter().any(|spelling| {
            spelling
                .get(..name.len())
                .is_some_and(|prefix| name.eq_ignore_ascii_case(prefix))
        }) {
            ambiguous |= prefix.replace(option).is_some();
        }
    }
    if ambiguous { None } else { prefix }
}

/// Apply the package publication model before the command's declarative owner.
pub(in crate::models) fn with_package_publication(
    owner: Box<dyn CommandModel>,
) -> Box<dyn CommandModel> {
    Box::new(PackagePublicationOwner { owner })
}

/// Preserve the identity components selected by publication arguments and
/// supplied package metadata. Unobserved configuration remains unresolved.
pub(in crate::models) fn literal_package_dispatch(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
) -> bool {
    if registry_ownership_dispatch(builder, ctx, node) {
        return true;
    }
    let command = ctx
        .argv
        .first()
        .and_then(|word| dispatch_program_name(word, ctx.os_dialect(builder)))
        .unwrap_or("");
    let Some(ecosystem) = ecosystem(command) else {
        return false;
    };
    // pnpm's workspace selectors precede the subcommand: `pnpm -r publish`,
    // `pnpm --filter <selector> publish`.
    let mut pnpm_start = 1;
    while let Some(width) = match ctx.argv.get(pnpm_start).and_then(Word::as_literal) {
        _ if command != "pnpm" => None,
        Some("-r" | "--recursive") => Some(1),
        Some("-F" | "--filter") if ctx.argv.len() > pnpm_start + 1 => Some(2),
        Some(word) if word.starts_with("--filter=") => Some(1),
        _ => pnpm_boolean_option(ctx.argv, pnpm_start, "dry-run").map(|(width, _)| width),
    } {
        pnpm_start += width;
    }
    let mut unknown = Vec::new();
    let (action, start) = match command {
        "gem" => {
            let (index, leading) = match gem_publication_head(ctx.argv) {
                Some(GemHead::Command(index, leading)) => (index, leading),
                Some(GemHead::Information) => return true,
                None => return false,
            };
            unknown = leading;
            (
                if ctx.argv[index].as_literal() == Some("yank") {
                    "yank"
                } else {
                    "publish"
                },
                index + 1,
            )
        }
        "twine" | "uv" | "poetry" | "hatch" | "flit" | "dotnet" | "nuget" => {
            let Some((start, leading)) = publication_head(command, ctx.argv) else {
                return false;
            };
            unknown = leading;
            ("publish", start)
        }
        "yarn"
            if ctx.argv.get(1).and_then(Word::as_literal) == Some("npm")
                && ctx.argv.get(2).and_then(Word::as_literal) == Some("publish") =>
        {
            ("publish", 3)
        }
        "pnpm" if pnpm_start > 1 => match ctx.argv.get(pnpm_start).and_then(Word::as_literal) {
            Some("publish") => ("publish", pnpm_start + 1),
            _ => return false,
        },
        "pnpm" | "yarn" | "bun"
            if matches!(
                ctx.argv.get(1).and_then(Word::as_literal),
                Some("publish" | "unpublish")
            ) =>
        {
            (
                if ctx.argv[1].as_literal() == Some("unpublish") {
                    "remove"
                } else {
                    "publish"
                },
                2,
            )
        }
        "cargo" => {
            let Some(selected) = cargo_subcommand(ctx.argv) else {
                return false;
            };
            let index = selected.index;
            if ctx.argv[index].as_literal() != Some("publish") {
                return false;
            }
            ("publish", index + 1)
        }
        _ => return false,
    };
    let model_node = node;
    let node = reviewed_source_node(
        builder,
        ctx,
        node,
        "package/publication@2026-09:https://guides.rubygems.org/command-reference/;https://twine.readthedocs.io/en/stable/;https://docs.astral.sh/uv/guides/publish/;https://python-poetry.org/docs/repositories/;https://hatch.pypa.io/latest/publish/;https://flit.pypa.io/en/stable/upload.html;https://learn.microsoft.com/nuget/reference/cli-reference/cli-ref-push;https://pnpm.io/cli/publish;https://bun.com/docs/pm/cli/publish;https://yarnpkg.com/cli/npm/publish;https://classic.yarnpkg.com/en/docs/cli/publish",
    );
    let mut operands = Vec::new();
    let mut dry_run = false;
    let mut invalid = false;
    let mut display = false;
    let mut pnpm_version = false;
    let mut poetry_build = false;
    let mut gem_version_value: Option<String> = None;
    let mut selected_options = BTreeMap::new();
    let mut positional = false;
    let preserve_options = matches!(
        command,
        "cargo" | "twine" | "uv" | "poetry" | "hatch" | "flit" | "dotnet" | "nuget"
    );
    let value_options: &[&str] = match command {
        "cargo" => &[
            "--manifest-path",
            "--registry",
            "--index",
            "--token",
            "-p",
            "--package",
            "--exclude",
            "--target",
            "--target-dir",
            "--features",
            "-F",
            "-j",
            "--jobs",
            "--color",
            "--config",
            "-Z",
        ],
        "gem" if action == "yank" => &[
            "-v",
            "--version",
            "--host",
            "--key",
            "--platform",
            "--ruby-abi",
            "--otp",
            "--config-file",
        ],
        "gem" => &["--host", "--key", "--otp", "--config-file"],
        "twine" => &[
            "-r",
            "--repository",
            "--repository-url",
            "--sign-with",
            "-i",
            "--identity",
            "-u",
            "--username",
            "-p",
            "--password",
            "-c",
            "--comment",
            "--config-file",
            "--cert",
            "--client-cert",
        ],
        "uv" => &[
            "--publish-url",
            "--index",
            "--check-url",
            "-t",
            "--token",
            "-u",
            "--username",
            "-p",
            "--password",
            "--keyring-provider",
            "--trusted-publishing",
            "--allow-insecure-host",
            "--trusted-host",
            "--cache-dir",
            "--config-file",
            "--color",
            "--directory",
            "--project",
        ],
        "pnpm" => &[
            "--tag",
            "--access",
            "--registry",
            "--otp",
            "-F",
            "--filter",
            "--publish-branch",
        ],
        "yarn" => &["--tag", "--access", "--new-version"],
        "bun" => &["--tag", "--access"],
        "poetry" => &[
            "--directory",
            "--project",
            "-C",
            "-P",
            "--repository",
            "-u",
            "--username",
            "-p",
            "--password",
            "--cert",
            "--client-cert",
            "--dist-dir",
        ],
        "flit" => &["--repository", "--format", "--pypirc"],
        "hatch" => &[
            "-r",
            "--repo",
            "-u",
            "--user",
            "-a",
            "--auth",
            "--ca-cert",
            "--client-cert",
            "--client-key",
            "-p",
            "--publisher",
            "-o",
            "--option",
        ],
        "dotnet" => &[
            "--source",
            "--api-key",
            "--symbol-api-key",
            "-sk",
            "--symbol-source",
            "-ss",
            "--timeout",
            "-t",
            "--configfile",
        ],
        "nuget" => &[
            "-Source",
            "-ApiKey",
            "-SymbolApiKey",
            "-SymbolSource",
            "-Timeout",
            "-ConfigFile",
            "-Verbosity",
        ],
        _ => &[],
    };
    let boolean_options: &[&str] = match command {
        "cargo" => &[
            "-h",
            "--help",
            "-n",
            "--dry-run",
            "--allow-dirty",
            "--no-verify",
            "--locked",
            "--workspace",
            "--offline",
            "--frozen",
            "--all-features",
            "--no-default-features",
            "-q",
            "--quiet",
            "-v",
            "--verbose",
        ],
        "twine" => &[
            "--attestations",
            "-s",
            "--sign",
            "--non-interactive",
            "--skip-existing",
            "--verbose",
            "--disable-progress-bar",
        ],
        "uv" => &[
            "--no-attestations",
            "--offline",
            "--no-cache",
            "--no-cache-dir",
            "-n",
            "--no-config",
            "--system-certs",
            "--managed-python",
            "--no-managed-python",
            "--no-progress",
            "--no-python-downloads",
            "-q",
            "--quiet",
            "-v",
            "--verbose",
        ],
        "hatch" => &["-n", "--no-prompt", "--initialize-auth", "-y", "--yes"],
        "poetry" => &["--build", "--skip-existing", "-n", "--no-interaction"],
        "flit" => &["--use-vcs", "--no-use-vcs"],
        "gem" => &[
            "-V",
            "--verbose",
            "--no-verbose",
            "-q",
            "--quiet",
            "--silent",
            "--backtrace",
            "--debug",
            "--norc",
        ],
        // Git checks and reporting do not change what pnpm uploads.
        "pnpm" => &[
            "-r",
            "--recursive",
            "--no-git-checks",
            "--force",
            "--json",
            "--report-summary",
            "--ignore-scripts",
        ],
        "yarn" => &["--non-interactive"],
        "dotnet" => &[
            "--skip-duplicate",
            "--no-symbols",
            "-n",
            "--interactive",
            "--no-service-endpoint",
            "--disable-buffering",
            "-d",
            "--force-english-output",
            "--allow-insecure-connections",
        ],
        "nuget" => &[
            "-Help",
            "-SkipDuplicate",
            "-NoSymbols",
            "-NonInteractive",
            "-NoServiceEndpoint",
            "-DisableBuffering",
            "-ForceEnglishOutput",
            "-AllowInsecureConnections",
        ],
        _ => &[],
    };
    let option_start = if command == "pnpm" { 1 } else { start };
    if command == "cargo" {
        let offset = start - 1;
        let argv = &ctx.argv[offset..];
        let spec = FlagSpec {
            allow_abbreviation: false,
            value_flags: value_options,
            known_flags: boolean_options,
        };
        let scanned = args::scan_clap(argv, &spec);
        for flag in scanned.flags {
            let raw = &argv[flag.index as usize];
            if scanned
                .unknown_flags
                .iter()
                .any(|(index, _)| *index == flag.index)
            {
                continue;
            }
            if value_options.contains(&flag.name) {
                if let Some(value) = flag
                    .value
                    .as_ref()
                    .and_then(Word::as_literal)
                    .filter(|value| !value.is_empty())
                {
                    selected_options.insert(flag.name.to_owned(), value.to_owned());
                } else {
                    unknown.push((offset as u32 + flag.index, raw.render_raw()));
                }
            } else if raw
                .as_literal()
                .is_some_and(|word| word.starts_with("--") && word.contains('='))
            {
                unknown.push((offset as u32 + flag.index, raw.render_raw()));
            } else {
                display |= matches!(flag.name, "-h" | "--help");
                dry_run |= matches!(flag.name, "-n" | "--dry-run");
            }
        }
        unknown.extend(
            scanned
                .unknown_flags
                .into_iter()
                .map(|(index, word)| (offset as u32 + index, word)),
        );
        operands.extend(
            scanned
                .operands
                .into_iter()
                .map(|(index, _)| offset + index as usize),
        );
    }
    let consumes_dashed_values = matches!(command, "hatch" | "nuget");
    let mut index = option_start;
    while command != "cargo" && index < ctx.argv.len() {
        if command == "pnpm" && index == pnpm_start {
            index += 1;
            continue;
        }
        let word = &ctx.argv[index];
        let Some(text) = word.as_literal() else {
            if word
                .parts
                .iter()
                .any(|part| matches!(part, crate::word::WordPart::Glob(_)))
            {
                operands.push(index);
            } else {
                invalid = true;
            }
            index += 1;
            continue;
        };
        let nuget_key = (command == "nuget")
            .then(|| nuget_option(text, value_options.iter().chain(boolean_options).copied()))
            .flatten();
        if !positional && text == "--" && command != "nuget" {
            positional = true;
        } else if nuget_key == Some("-Help") {
            display = !text.ends_with('-');
        } else if !positional
            && command == "pnpm"
            && let Some((width, value)) = pnpm_boolean_option(ctx.argv, index, "dry-run")
        {
            dry_run = value;
            index += width - 1;
        } else if !positional
            && command == "pnpm"
            && let Some((width, value)) = pnpm_boolean_option(ctx.argv, index, "help")
        {
            display = value;
            index += width - 1;
        } else if !positional
            && command == "pnpm"
            && let Some((width, value)) = pnpm_boolean_option(ctx.argv, index, "version")
        {
            pnpm_version = value;
            index += width - 1;
        } else if !positional
            && (preserve_options && publication_help(command, text)
                || !preserve_options && text == "--help"
                || command == "poetry" && matches!(text, "-V" | "--version")
                || text == "-h" && matches!(command, "gem" | "bun" | "yarn")
                || command == "yarn"
                    && start == 3
                    && text
                        .strip_prefix("--help=")
                        .or_else(|| text.strip_prefix("-h="))
                        .is_some_and(|value| {
                            !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
                        }))
        {
            display = true;
        } else if !positional && command == "poetry" && text == "--build" {
            poetry_build = true;
        } else if !positional && text == "--dry-run" {
            // Only these clients document a no-upload run. `hatch publish`
            // does not: its option list ends at `--yes`, so the flag is an
            // unrecognized argument there, not a suppressed publication.
            if matches!(command, "uv" | "poetry" | "pnpm" | "yarn" | "bun") {
                dry_run = true;
            } else if preserve_options {
                unknown.push((index as u32, text.to_owned()));
            } else {
                invalid = true;
            }
        } else if !positional && text.starts_with('-') {
            let (key, attached) = if command == "nuget" {
                (nuget_key.unwrap_or(text), None)
            } else if let Some((key, value)) = text
                .split_once(if command == "dotnet" {
                    &['=', ':'][..]
                } else {
                    &['='][..]
                })
                .filter(|(key, _)| {
                    key.starts_with("--")
                        || !preserve_options
                        || key.len() == 2 && command != "hatch"
                        || command == "dotnet"
                })
            {
                (key, Some(value))
            } else if preserve_options
                && !text.starts_with("--")
                && !value_options.contains(&text)
                && let Some((short, attached)) = text.get(..2).zip(text.get(2..))
                && !attached.is_empty()
                && (value_options.contains(&short)
                    || command == "poetry" && short == "-r"
                    || command == "dotnet" && matches!(short, "-s" | "-k"))
            {
                (short, Some(attached))
            } else {
                (text, None)
            };
            let key = match (command, key) {
                ("twine" | "poetry", "-r") => "--repository",
                ("hatch", "-r") => "--repo",
                ("dotnet", "-s") => "--source",
                ("dotnet", "-k") => "--api-key",
                ("gem", "-k") => "--key",
                ("gem", "-p") if action == "yank" => "--platform",
                _ => key,
            };
            if value_options.contains(&key) && attached.is_none() {
                if index + 1 >= ctx.argv.len()
                    || ctx.argv[index + 1].as_literal().is_none_or(|value| {
                        !consumes_dashed_values && (value.is_empty() || value.starts_with('-'))
                    })
                {
                    if preserve_options {
                        unknown.push((index as u32, text.to_owned()));
                        if ctx
                            .argv
                            .get(index + 1)
                            .is_some_and(|word| word.as_literal().is_none())
                        {
                            index += 1;
                        }
                    } else {
                        invalid = true;
                    }
                } else {
                    if command == "gem" && action == "yank" && matches!(key, "-v" | "--version") {
                        gem_version_value = ctx.argv[index + 1].as_literal().map(str::to_owned);
                    }
                    if let Some(value) = ctx.argv[index + 1]
                        .as_literal()
                        .filter(|value| !value.is_empty())
                    {
                        selected_options.insert(key.to_owned(), value.to_owned());
                    }
                    index += 1;
                }
            } else if value_options.contains(&key) && attached == Some("") && command != "hatch" {
                if preserve_options {
                    unknown.push((index as u32, text.to_owned()));
                } else {
                    invalid = true;
                }
            } else if command == "gem"
                && action == "yank"
                && matches!(key, "-v" | "--version")
                && let Some(value) = attached
            {
                gem_version_value = Some(value.to_owned());
            } else if command == "gem"
                && action == "yank"
                && let Some(value) = text.strip_prefix("-v").filter(|value| !value.is_empty())
            {
                // OptionParser attaches a short option's value: `-v3.0.0`.
                gem_version_value = Some(value.to_owned());
            } else if boolean_options.contains(&key) {
                if attached.is_some() {
                    if preserve_options {
                        unknown.push((index as u32, text.to_owned()));
                    } else {
                        invalid = true;
                    }
                }
            } else if !value_options.contains(&key) {
                unknown.push((index as u32, text.to_owned()));
            }
            if value_options.contains(&key)
                && let Some(value) = attached.filter(|value| !value.is_empty())
            {
                selected_options.insert(key.to_string(), value.to_string());
            }
        } else {
            operands.push(index);
        }
        index += 1;
    }
    if !unknown.is_empty() {
        unrecognized_arguments_boundary(
            builder,
            node,
            &["artifact", "network", "filesystem", "process"],
            &unknown,
        );
        builder.argument_rejection(model_node, "the package client may reject these options");
    }
    if (display || pnpm_version) && !invalid {
        return true;
    }
    let allows_current_project = matches!(
        command,
        "cargo" | "pnpm" | "yarn" | "bun" | "uv" | "poetry" | "hatch" | "flit"
    );
    let cardinality_invalid = match command {
        "cargo" | "poetry" | "flit" => !operands.is_empty(),
        "dotnet" => operands.len() > 1,
        "nuget" => operands.len() > 2,
        "yarn" if start == 3 => !operands.is_empty(),
        "pnpm" | "yarn" | "bun" => operands.len() > 1,
        "gem" if action == "yank" => gem_version_value.is_none() || operands.len() != 1,
        "gem" => operands.len() != 1,
        _ => false,
    };
    if invalid || cardinality_invalid || (operands.is_empty() && !allows_current_project) {
        builder.boundary(Boundary {
            reason: BoundaryReason::UNRECOGNIZED_ARGUMENTS,
            class: BoundaryClass::Unmodeled,
            scope: BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: ["artifact", "network", "filesystem", "process"]
                .iter()
                .map(|domain| Domain::new(*domain))
                .collect(),
            provenance: vec![node],
            limit: None,
            detail: Some("package publication arguments are incomplete or unsupported".into()),
        });
        return true;
    }
    if command == "gem" && matches!(action, "publish" | "yank") && operands.len() != 1 {
        artifact_boundary(
            builder,
            node,
            &["artifact", "network"],
            BoundaryReason::MODEL_COVERAGE,
            "gem push accepts one package file",
        );
        return true;
    }
    if poetry_build {
        artifact_environment_boundary(
            builder,
            node,
            &["artifact", "filesystem", "network", "process"],
            BoundaryReason::PACKAGE_SCRIPTS,
            "Poetry publication build backend may execute project code",
        );
    }
    let mut attrs = Attrs::new();
    attrs.insert("active".into(), AttrValue::Bool(true));
    attrs.insert("dry_run".into(), AttrValue::Bool(false));
    attrs.insert("package_manager".into(), AttrValue::String(command.into()));
    attrs.insert("ecosystem".into(), AttrValue::String(ecosystem.into()));
    attrs.insert("action".into(), AttrValue::String(action.into()));
    let pattern_target = operands.iter().any(|index| {
        ctx.argv[*index]
            .parts
            .iter()
            .any(|part| matches!(part, crate::word::WordPart::Glob(_)))
    });
    attrs.insert(
        "selection".into(),
        AttrValue::String(if pattern_target { "pattern" } else { "unknown" }.into()),
    );
    // A publication's operands name the files to upload, not the artifact:
    // which distributions a pattern expands to is the `selection` attribute
    // above, and the client publishes whatever it matches rather than nothing.
    // A yank or an unpublish takes the artifact's own name there instead, so a
    // pattern leaves the requested artifact unknown.
    let request_assurance = if pattern_target && matches!(action, "yank" | "remove") {
        effinterp_proto::RequestAssurance::Conservative
    } else {
        effinterp_proto::RequestAssurance::Exact
    };
    if let Some(version) = gem_version_value {
        attrs.insert("version".into(), AttrValue::String(version));
    }
    // Registry aliases select configuration entries, not literal endpoints.
    for (option, attribute) in match command {
        "cargo" => &[("--registry", "registry_name"), ("--index", "registry")][..],
        "gem" => &[
            ("--host", "registry"),
            ("--platform", "platform"),
            ("--ruby-abi", "ruby_abi"),
        ][..],
        "twine" => &[
            ("--repository-url", "registry"),
            ("--repository", "registry_name"),
        ][..],
        "uv" => &[("--publish-url", "registry"), ("--index", "registry_name")][..],
        "poetry" | "flit" => &[("--repository", "registry_name")][..],
        "hatch" => &[("--repo", "registry_name")][..],
        "dotnet" => &[("--source", "registry")][..],
        "nuget" => &[("-Source", "registry")][..],
        _ => &[("--registry", "registry"), ("--tag", "tag")][..],
    } {
        if let Some(value) = selected_options.get(*option) {
            let attribute = if matches!(command, "dotnet" | "nuget")
                && !value.starts_with("https://")
                && !value.starts_with("http://")
            {
                "registry_name"
            } else {
                attribute
            };
            attrs.insert(attribute.into(), AttrValue::String(value.clone()));
        }
    }
    if action == "yank" {
        if let Some(package) = operands
            .first()
            .and_then(|index| ctx.argv[*index].as_literal())
        {
            attrs.insert("package".into(), AttrValue::String(package.into()));
        }
        attrs.insert("scope".into(), AttrValue::String("version".into()));
    }
    let mut source_node = node;
    let resource = if ecosystem == "npm" && action == "publish" {
        let mut name = unresolved_artifact();
        let mut version = unresolved_artifact();
        let endpoint = selected_options
            .get("--registry")
            .map_or_else(unresolved_artifact, |value| literal_artifact_field(value));
        // A recursive or filtered pnpm publication publishes the selected
        // workspace packages, which are not read here.
        let workspace = command == "pnpm"
            && ctx.argv[option_start..]
                .iter()
                .take_while(|word| word.as_literal() != Some("--"))
                .filter_map(Word::as_literal)
                .any(|word| {
                    matches!(word, "-r" | "--recursive" | "-F" | "--filter")
                        || word.starts_with("--filter=")
                });
        if workspace {
            artifact_boundary(
                builder,
                node,
                &["artifact", "filesystem"],
                BoundaryReason::MODEL_COVERAGE,
                "pnpm workspace selection leaves the published packages unresolved",
            );
        }
        let directory = operands
            .first()
            .map_or(Some("."), |index| ctx.argv[*index].as_literal())
            .filter(|path| {
                !workspace
                    && !path.ends_with(".tgz")
                    && !path.ends_with(".tar.gz")
                    && !path.contains("://")
            });
        if let Some(directory) = directory {
            let path = if directory == "." {
                "package.json".into()
            } else {
                format!("{directory}/package.json")
            };
            arg_effect(
                builder,
                ctx,
                node,
                operands.first().copied().unwrap_or(start) as u32,
                "filesystem.read",
                ctx.resolve_fs_word(&Word::literal(&path)),
                Attrs::new(),
            );
            builder.declare_coverage(Domain::new("filesystem"), CoverageLevel::Full);
            if let Some((origin, manifest)) = package_metadata(builder, ctx, &path) {
                source_node = builder.node(ProvenanceKind::ToolArgument { name: origin }, &[node]);
                // pnpm can select a different package via publishConfig.directory.
                // Yarn Classic prompts for a new version before publishing.
                if command != "pnpm"
                    || manifest
                        .get("publishConfig")
                        .and_then(|v| v.get("directory"))
                        .is_none()
                {
                    if let Some(value) = manifest
                        .get("name")
                        .and_then(|v| v.as_str())
                        .filter(|v| !v.is_empty())
                    {
                        name = literal_artifact_field(value);
                    }
                    if (command != "yarn" || start == 3)
                        && let Some(value) = manifest
                            .get("version")
                            .and_then(|v| v.as_str())
                            .filter(|v| exact_npm_version(v))
                    {
                        version = literal_artifact_field(value);
                    }
                }
            }
        }
        artifact_resource(
            ArtifactEcosystem::Npm,
            endpoint,
            name,
            ArtifactReference::Version { value: version },
        )
    } else {
        unresolved_artifact()
    };
    if dry_run {
        let index = operands.first().copied().unwrap_or(start);
        arg_effect(
            builder,
            ctx,
            node,
            index as u32,
            "network.request",
            unresolved_resource("network"),
            Attrs::new(),
        );
        artifact_environment_boundary(
            builder,
            node,
            &["artifact", "network"],
            BoundaryReason::REVIEWED_COMMAND_SURFACE,
            "package publication dry-run does not upload an artifact",
        );
        return true;
    }
    if action == "yank" {
        let arg = operands.first().copied().unwrap_or(start);
        let arg_provenance = arg_node(builder, ctx, arg as u32);
        builder.effect(Effect {
            request_assurance,
            id: Default::default(),
            operation: Operation::new("artifact.yank_request"),
            resource: unresolved_resource("artifact"),
            attributes: attrs.clone(),
            modality: Modality::MustOnSuccess,
            realm: ExecutionRealm::Host,
            condition: None,
            execution: ExecutionNodeRef(0),
            provenance: vec![arg_provenance, node],
        });
        emit_artifact_mutation(
            builder,
            ctx,
            node,
            None,
            arg,
            "artifact.delete",
            unresolved_resource("artifact"),
            attrs,
            None,
        );
        builder.declare_coverage(Domain::new("artifact"), CoverageLevel::Full);
        return true;
    }
    emit_artifact_mutation(
        builder,
        ctx,
        node,
        (source_node != node).then_some(source_node),
        operands.first().copied().unwrap_or(start),
        if action == "remove" {
            "artifact.delete"
        } else {
            "artifact.publish"
        },
        resource,
        attrs,
        Some(request_assurance),
    );
    true
}

struct LiteralPackagePublication;

fn package_publication_selected(argv: &[Word]) -> bool {
    // A model's binding hooks see only argv, so a spelled path is judged by
    // the POSIX program directories, without the host's own additions.
    let command = argv
        .first()
        .and_then(|word| dispatch_program_name(word, effinterp_proto::OsDialect::Unknown));
    let sub = argv.get(1).and_then(Word::as_literal);
    (command == Some("gem") && matches!(gem_publication_head(argv), Some(GemHead::Command(..))))
        || command.is_some_and(|command| publication_head(command, argv).is_some())
        || matches!(
            (command, sub),
            (Some("gem"), Some("push" | "yank" | "owner"))
                | (Some("pnpm" | "yarn" | "bun"), Some("publish" | "unpublish"))
                | (Some("cargo"), Some("publish"))
        )
}

/// Register handwritten package publication for commands without a model document.
pub(in crate::models) fn literal_package_publication_models() -> Vec<Box<dyn CommandModel>> {
    vec![Box::new(LiteralPackagePublication)]
}

impl CommandModel for LiteralPackagePublication {
    fn domains(&self) -> &'static [&'static str] {
        &["artifact", "filesystem", "network", "process"]
    }

    fn id(&self) -> &'static str {
        "package/publication@v1"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["twine", "hatch", "flit"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
        if !literal_package_dispatch(builder, ctx, node) {
            artifact_boundary(
                builder,
                node,
                &["artifact", "network", "filesystem", "process"],
                BoundaryReason::MODEL_COVERAGE,
                "package publication command surface is unmodeled",
            );
        }
    }
}

impl CommandModel for PackagePublicationOwner {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        self.owner.id()
    }

    fn command_names(&self) -> &'static [&'static str] {
        self.owner.command_names()
    }

    fn declaration_digest(&self) -> Option<&str> {
        self.owner.declaration_digest()
    }

    fn matches_subcommand(&self, argv: &[Word], name: &str) -> bool {
        self.owner.matches_subcommand(argv, name)
    }

    fn records_process(&self) -> bool {
        self.owner.records_process()
    }

    fn stdout_value_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        if package_publication_selected(argv) {
            Vec::new()
        } else {
            self.owner.stdout_value_bindings(argv)
        }
    }

    fn causal_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        if package_publication_selected(argv) {
            Vec::new()
        } else {
            self.owner.causal_bindings(argv)
        }
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
        if !literal_package_dispatch(builder, ctx, node) {
            self.owner.apply(builder, ctx, node);
        }
    }
}
