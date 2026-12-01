use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain, Effect,
    ExecutionEdgeKind, ExecutionNodeRef, ExecutionRealm, Modality, Operation, ProvenanceKind,
    ProvenanceRef, Subject,
};

use super::PkgMgr;
use super::npm_project::{NpmDirectory, npm_local_prefix, npm_projects};
use super::package_lifecycle::npm_ignore_scripts;
use crate::SourcePurpose;
use crate::builder::PlanBuilder;
use crate::models::artifact::{NpmOptions, NpmSetting};
use crate::models::common::{arg_node, unrecognized_arguments_boundary};
use crate::models::{CommandModel, InvocationCtx, source_refusal_detail};
use crate::nest::{SourceResolution, Transition};
use crate::word::{Word, WordPart};

/// Follows explicit and shorthand package scripts from the selected
/// manifest. Only one nested script run can reuse that manifest.
pub(super) fn package_script_dispatch(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    mgr: &str,
    sub: &str,
    sub_index: usize,
    script_manager: bool,
) -> bool {
    let builtin = is_package_manager_builtin(mgr, sub);
    // npm 11 aliases `run` as `run-script`, `rum` and `urn`.
    let run = matches!(sub, "run" | "run-script") || (mgr == "npm" && matches!(sub, "rum" | "urn"));
    let npm = (mgr == "npm").then(|| crate::models::artifact::npm_options(ctx, 1));
    let script = if script_manager {
        if run {
            // Options before the script name belong to the manager. Never
            // interpret an option (or its value) as a manifest script.
            let index = if let Some(options) = &npm {
                options
                    .operands
                    .iter()
                    .copied()
                    .find(|index| *index > sub_index)
            } else {
                (sub_index + 1..ctx.argv.len())
                    .find(|&index| !ctx.argv[index].literal_prefix().starts_with('-'))
            }
            .unwrap_or(ctx.argv.len());
            Some((
                index,
                ctx.argv
                    .get(index)
                    .and_then(|word| word.as_literal())
                    .unwrap_or(""),
            ))
        } else if matches!(mgr, "npm" | "pnpm") && matches!(sub, "t" | "tst") {
            // npm and pnpm alias `test` as `t` and `tst`.
            Some((sub_index, "test"))
        } else if (mgr == "npm" && matches!(sub, "test" | "start" | "stop" | "restart"))
            || (mgr == "pnpm" && sub == "test")
            || (mgr != "npm" && !builtin && !is_package_install_family(sub))
        {
            Some((sub_index, sub))
        } else {
            None
        }
    } else {
        None
    };
    let unsupported_selection = script_manager
        && mgr != "npm"
        && has_unsupported_package_selection(ctx, mgr, script.map(|(index, _)| index));
    if unsupported_selection
        && !matches!(
            sub,
            "install" | "i" | "add" | "remove" | "rm" | "uninstall" | "update" | "upgrade"
        )
    {
        unresolved_package_script(
            builder,
            model_node,
            "workspace/lifecycle selection is not modeled".to_string(),
        );
        return true;
    }
    // Retargeting options for the other managers may change the manifest.
    let leading = &ctx.argv[1..if sub.is_empty() {
        ctx.argv.len()
    } else {
        sub_index
    }];
    let leading_options = leading
        .iter()
        .any(|word| word.as_literal().is_none_or(|word| word.starts_with('-')));
    if mgr != "npm" && script_manager && leading_options {
        builder.boundary(Boundary {
            reason: BoundaryReason::UNRESOLVED_PACKAGE_SCRIPT,
            class: BoundaryClass::Unresolved,
            scope: BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: vec![
                Domain::new("filesystem"),
                Domain::new("network"),
                Domain::new("process"),
            ],
            provenance: vec![model_node],
            limit: None,
            detail: Some("package manager options are not modeled".to_string()),
        });
        return true;
    }
    if let Some((index, name)) = script {
        if let Some(options) = &npm {
            let projects = npm_projects(builder, ctx, model_node, sub_index, options);
            if projects.is_empty() {
                return true;
            }
            let prefix = NpmDirectory::from_operand(ctx, npm_local_prefix(options));
            let ignore_scripts =
                npm_ignore_scripts(builder, &prefix.context(ctx), options) == NpmSetting::Proven;
            for project in projects {
                if matches!(project, NpmDirectory::Unresolved) {
                    unresolved_package_script(
                        builder,
                        model_node,
                        "npm project selection is unresolved".into(),
                    );
                    continue;
                }
                let project = project.context(ctx);
                follow_package_script(
                    builder,
                    &project,
                    model_node,
                    mgr,
                    sub_index,
                    run,
                    index,
                    name,
                    Some((options, ignore_scripts)),
                );
            }
            options.report_unresolved(builder, model_node);
            return true;
        } else if run {
            let mut unknown = Vec::new();
            for option_index in sub_index + 1..index {
                let option = &ctx.argv[option_index];
                if option
                    .as_literal()
                    .is_some_and(|word| is_neutral_run_option(mgr, word))
                {
                    continue;
                }
                // An attached value cannot take the script name as its value.
                // A known selector may still change the script or its context.
                if option.split_assignment().is_some_and(|(key, _)| {
                    key.starts_with("--")
                        && !matches!(
                            key,
                            "--help"
                                | "--version"
                                | "--cwd"
                                | "--dir"
                                | "--into"
                                | "--workspace-root"
                                | "--filter"
                                | "--workspaces"
                                | "--if-present"
                                | "--ignore-scripts"
                                | "--config"
                                | "--userconfig"
                                | "--globalconfig"
                                | "--use-yarnrc"
                                | "--modules-folder"
                                | "--env-file"
                                | "--shell"
                                | "--script-shell"
                                | "--eval"
                                | "--print"
                                | "--require"
                                | "--import"
                                | "--preload"
                                | "--node-options"
                                | "--use-node-version"
                        )
                }) {
                    unknown.push((option_index as u32, option.render_raw()));
                    continue;
                }
                unresolved_package_script(
                    builder,
                    model_node,
                    "package run options are not modeled".to_string(),
                );
                return true;
            }
            unrecognized_arguments_boundary(
                builder,
                model_node,
                &["filesystem", "network", "process"],
                &unknown,
            );
        }
        follow_package_script(
            builder, ctx, model_node, mgr, sub_index, run, index, name, None,
        );
        return true;
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn follow_package_script(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    mgr: &str,
    sub_index: usize,
    run: bool,
    index: usize,
    name: &str,
    npm: Option<(&NpmOptions, bool)>,
) {
    // `--if-present` makes a missing script a no-op. npm reads it
    // anywhere before `--`; pnpm only before the script name.
    let if_present = match mgr {
        "npm" => ctx.argv[1..]
            .iter()
            .take_while(|word| word.as_literal() != Some("--"))
            .any(|word| word.as_literal() == Some("--if-present")),
        "pnpm" => {
            run && ctx.argv[sub_index + 1..index.min(ctx.argv.len())]
                .iter()
                .any(|word| word.as_literal() == Some("--if-present"))
        }
        _ => false,
    };
    let arg = arg_node(builder, ctx, index.min(ctx.argv.len() - 1) as u32);
    // A run in a followed script's text reads the manifest that script
    // came from when its cwd resolves to it and nothing may have
    // written it since. Source resolution is off inside the script,
    // so any other manifest stays unresolved.
    let inherited = ctx
        .nest
        .package_manifest
        .borrow()
        .clone()
        .filter(|(origin, _)| {
            crate::paths::join_source_path(ctx.runtime_cwd, "package.json")
                .is_some_and(|(_, path)| path == *origin)
                && matches!(
                    builder.written_source(origin, |resource, path| {
                        ctx.nest.source_mutation_may_alias(resource, path)
                    }),
                    crate::builder::WrittenSource::Host
                )
        });
    let nested = inherited.is_some();
    let resolved = match inherited {
        Some((origin, source)) => SourceResolution::Source { origin, source },
        None => ctx.resolve_source_operand(builder, "package.json", SourcePurpose::InvocationInput),
    };
    // Whether the observed manifest proves no script of this name.
    let mut script_absent = false;
    if let SourceResolution::Source {
        origin,
        source: manifest,
    } = &resolved
    {
        let read = builder.node(
            ProvenanceKind::ToolArgument {
                name: origin.clone(),
            },
            &[model_node, arg],
        );
        builder.effect(Effect {
            request_assurance: effinterp_proto::RequestAssurance::Conservative,
            id: Default::default(),
            operation: Operation::new("filesystem.read"),
            resource: ctx.resolve_fs_word(&Word::literal("package.json")),
            attributes: Default::default(),
            modality: Modality::May,
            realm: ExecutionRealm::Host,
            condition: None,
            execution: ExecutionNodeRef(0),
            provenance: vec![model_node, arg, read],
        });
        builder.declare_coverage(Domain::new("filesystem"), CoverageLevel::Full);
        if let Ok(json) = serde_json::from_str::<serde_json::Value>(manifest)
            && json.is_object()
        {
            if npm.is_some() && run && index == ctx.argv.len() {
                return;
            }
            let scripts = json.get("scripts").filter(|scripts| scripts.is_object());
            let main = scripts.and_then(|scripts| scripts.get(name));
            let default_start = mgr == "npm" && name == "start" && main.is_none();
            script_absent = main.is_none() && (scripts.is_some() || json.get("scripts").is_none());
            if if_present
                && main.is_none()
                && !default_start
                && (scripts.is_some() || json.get("scripts").is_none())
            {
                return;
            }
            if main.and_then(|value| value.as_str()).is_some() || default_start {
                let tail = if let Some((options, _)) = npm {
                    options
                        .operands
                        .iter()
                        .copied()
                        .filter(|&operand| operand > index)
                        .map(|operand| &ctx.argv[operand])
                        .collect::<Vec<_>>()
                } else {
                    ctx.argv[(index + 1).min(ctx.argv.len())..].iter().collect()
                };
                if tail.iter().any(|word| word.as_literal().is_none()) {
                    unresolved_package_script(
                        builder,
                        model_node,
                        format!("{mgr} script {name:?}: arguments are not literal"),
                    );
                    return;
                }
                // A nested run's own script text gets no manifest,
                // so manifest execution follows one level.
                let outer_manifest = ctx
                    .nest
                    .package_manifest
                    .replace((!nested).then(|| (origin.clone(), manifest.clone())));
                for script_name in [
                    format!("pre{name}"),
                    name.to_string(),
                    format!("post{name}"),
                ] {
                    if script_name != name && npm.is_some_and(|(_, ignore)| ignore) {
                        continue;
                    }
                    let source = scripts
                        .and_then(|scripts| scripts.get(&script_name))
                        .and_then(|source| source.as_str());
                    if source.is_none() && !(default_start && script_name == name) {
                        continue;
                    }
                    let identity = builder.node(
                        ProvenanceKind::ToolArgument {
                            name: format!("{origin}:scripts.{script_name}"),
                        },
                        &[read, arg],
                    );
                    let custom_shell =
                        npm.is_some_and(|(options, _)| options.selects_script_shell());
                    let subject = if default_start && script_name == name && !custom_shell {
                        Subject::Exec {
                            argv: ["node".to_string(), "server.js".to_string()]
                                .into_iter()
                                .chain(
                                    tail.iter()
                                        .map(|word| word.as_literal().unwrap().to_string()),
                                )
                                .collect(),
                            cwd: ctx.cwd.map(str::to_string),
                            context: Default::default(),
                        }
                    } else {
                        let mut source = source.unwrap_or("node server.js").to_string();
                        if script_name == name {
                            for word in &tail {
                                source.push_str(" '");
                                source.push_str(&word.as_literal().unwrap().replace('\'', "'\\''"));
                                source.push('\'');
                            }
                        }
                        let Some(subject) = package_script_subject(
                            builder,
                            ctx,
                            npm.map(|(options, _)| options),
                            source,
                        ) else {
                            continue;
                        };
                        subject
                    };
                    // Only npm's default start exec may resolve server.js.
                    let previous = ctx.nest.source_resolution_disabled.get();
                    if custom_shell || matches!(subject, Subject::Shell { .. }) {
                        ctx.nest.source_resolution_disabled.set(true);
                    }
                    {
                        let origin = origin.clone();
                        let source_cwd = crate::models::source_parent(&origin).to_string();
                        ctx.nest.nest(
                            builder,
                            Transition::file(subject)
                                .origin(origin)
                                .kind(ExecutionEdgeKind::PackageScript)
                                .source_cwd(Some(&source_cwd))
                                .runtime_cwd(ctx.runtime_cwd)
                                .cwd(ctx.cwd_resource.clone(), ctx.cwd_node),
                            &[model_node, arg, read, identity],
                            ctx.depth,
                        );
                    };
                    ctx.nest.source_resolution_disabled.set(previous);
                }
                ctx.nest.package_manifest.replace(outer_manifest);
                return;
            }
        }
    }
    // Without a script of that name, pnpm's shorthand runs the command
    // as `pnpm exec` does, and Yarn's `run` and shorthand run the
    // dependency binary of that name. Unless the manifest proves the
    // script absent, both readings stay.
    if !name.is_empty() && (mgr == "yarn" || (mgr == "pnpm" && !run)) {
        local_binary(builder, ctx, model_node, mgr, index);
        if script_absent {
            return;
        }
    }
    let detail = format!("{mgr} script {name:?}");
    let detail = match resolved {
        SourceResolution::Refused(refusal) => {
            match source_refusal_detail(builder, refusal, &detail) {
                Some(detail) => detail,
                None => return,
            }
        }
        SourceResolution::UnsupportedEncoding => {
            format!("{detail}: source is not valid UTF-8")
        }
        _ => detail,
    };
    unresolved_package_script(builder, model_node, detail);
}

// Built-in commands take precedence over shorthand package scripts. These lists are
// pinned to npm 11.17.0, pnpm 12.3.4, Yarn Classic 1.22.22, and Bun 1.4.2 `--help`.
const NPM_BUILTIN_SUBCOMMANDS: &[&str] = &[
    "access",
    "adduser",
    "approve-scripts",
    "audit",
    "bugs",
    "cache",
    "ci",
    "completion",
    "config",
    "dedupe",
    "deny-scripts",
    "deprecate",
    "diff",
    "dist-tag",
    "docs",
    "doctor",
    "edit",
    "exec",
    "explain",
    "explore",
    "find-dupes",
    "fund",
    "get",
    "help",
    "help-search",
    "init",
    "install",
    "install-ci-test",
    "install-scripts",
    "install-test",
    "link",
    "ll",
    "login",
    "logout",
    "ls",
    "org",
    "outdated",
    "owner",
    "pack",
    "ping",
    "pkg",
    "prefix",
    "profile",
    "prune",
    "publish",
    "query",
    "rebuild",
    "repo",
    "restart",
    "root",
    "run",
    "sbom",
    "search",
    "set",
    "shrinkwrap",
    "stage",
    "star",
    "stars",
    "start",
    "stop",
    "team",
    "test",
    "token",
    "trust",
    "undeprecate",
    "uninstall",
    "unpublish",
    "unstar",
    "update",
    "version",
    "view",
    "whoami",
];

const PNPM_BUILTIN_SUBCOMMANDS: &[&str] = &[
    "access",
    "adduser",
    "add",
    "approve-builds",
    "audit",
    "bin",
    "bugs",
    "cache",
    "cat-file",
    "cat-index",
    "c",
    "change",
    "ci",
    "clean",
    "clean-install",
    "completion",
    "config",
    "create",
    "dedupe",
    "deploy",
    "deprecate",
    "dislink",
    "dist-tag",
    "dist-tags",
    "dlx",
    "docs",
    "doctor",
    "edit",
    "env",
    "exec",
    "fetch",
    "find",
    "find-hash",
    "get",
    "help",
    "home",
    "i",
    "ic",
    "ignored-builds",
    "import",
    "info",
    "init",
    "install",
    "install-clean",
    "install-test",
    "issues",
    "it",
    "la",
    "lane",
    "licences",
    "licenses",
    "link",
    "list",
    "ll",
    "ln",
    "login",
    "logout",
    "ls",
    "m",
    "multi",
    "outdated",
    "owner",
    "owners",
    "pack",
    "pack-app",
    "patch",
    "patch-commit",
    "patch-remove",
    "peers",
    "ping",
    "pkg",
    "prefix",
    "profile",
    "prune",
    "publish",
    "purge",
    "rb",
    "rebuild",
    "recursive",
    "remove",
    "repo",
    "restart",
    "root",
    "run",
    "rm",
    "rt",
    "runtime",
    "s",
    "sbom",
    "se",
    "search",
    "self-update",
    "set",
    "set-script",
    "show",
    "setup",
    "shim",
    "stage",
    "ss",
    "star",
    "stars",
    "start",
    "stop",
    "store",
    "team",
    "test",
    "token",
    "un",
    "undeprecate",
    "uni",
    "unlink",
    "uninstall",
    "unpublish",
    "unstar",
    "up",
    "update",
    "upgrade",
    "v",
    "version",
    "view",
    "whoami",
    "why",
    "with",
    "xmas",
];

const YARN_BUILTIN_SUBCOMMANDS: &[&str] = &[
    "access",
    "add",
    "audit",
    "autoclean",
    "bin",
    "cache",
    "check",
    "config",
    "create",
    "exec",
    "generate-lock-entry",
    "generateLockEntry",
    "global",
    "help",
    "import",
    "info",
    "init",
    "install",
    "licenses",
    "link",
    "list",
    "login",
    "logout",
    "node",
    "outdated",
    "owner",
    "pack",
    "policies",
    "publish",
    "remove",
    "run",
    "tag",
    "team",
    "unlink",
    "unplug",
    "upgrade",
    "upgrade-interactive",
    "upgradeInteractive",
    "version",
    "versions",
    "why",
    "workspace",
    "workspaces",
];

const BUN_BUILTIN_SUBCOMMANDS: &[&str] = &[
    "a", "add", "audit", "build", "c", "create", "dedupe", "exec", "i", "info", "init", "install",
    "link", "outdated", "patch", "pm", "prune", "publish", "remove", "repl", "rm", "run", "test",
    "unlink", "update", "upgrade", "why", "x",
];

/// Built-in package manager commands take precedence over shorthand scripts.
pub(super) fn is_package_manager_builtin(manager: &str, command: &str) -> bool {
    let commands = match manager {
        "npm" => NPM_BUILTIN_SUBCOMMANDS,
        "pnpm" => PNPM_BUILTIN_SUBCOMMANDS,
        "yarn" => YARN_BUILTIN_SUBCOMMANDS,
        "bun" => BUN_BUILTIN_SUBCOMMANDS,
        _ => return false,
    };
    commands.contains(&command)
}

fn is_package_install_family(command: &str) -> bool {
    matches!(
        command,
        "install"
            | "i"
            | "add"
            | "remove"
            | "rm"
            | "uninstall"
            | "upgrade"
            | "update"
            | "up"
            | "link"
            | "unlink"
            | "publish"
            | "init"
            | "create"
            | "exec"
            | "dlx"
            | "x"
            | ""
    )
}

/// npm passes a configured script shell to Node's spawn as one program name.
pub(in crate::models) fn package_script_subject(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    npm: Option<&NpmOptions>,
    source: String,
) -> Option<Subject> {
    let cwd = ctx.cwd.map(str::to_owned);
    if let Some(options) = npm.filter(|options| options.selects_script_shell()) {
        let Some(shell) = options.text("script-shell") else {
            unobserved_script_shell(builder, ctx);
            return None;
        };
        let argv = npm_shell_argv(ctx, shell, Word::literal(source))
            .into_iter()
            .map(|word| word.as_literal().unwrap().to_owned())
            .collect();
        return Some(Subject::Exec {
            argv,
            cwd,
            context: Default::default(),
        });
    }
    Some(Subject::Shell {
        source,
        cwd,
        context: Default::default(),
    })
}

/// npm exec escapes each literal argument before handing positional commands
/// to the selected shell. An unknown binary or cmd.exe's host-dependent
/// argument escaping leaves the command text unresolved under that shell.
pub(super) fn run_configured_package_command(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    npm: Option<&NpmOptions>,
    command: Option<&[Word]>,
    provenance: &[ProvenanceRef],
) -> bool {
    let Some(options) = npm.filter(|options| options.selects_script_shell()) else {
        return false;
    };
    let Some(shell) = options.text("script-shell") else {
        unobserved_script_shell(builder, ctx);
        return true;
    };
    let source = command
        .filter(|_| !npm_uses_cmd(ctx, shell))
        .map(|argv| {
            argv.iter()
                .map(|word| crate::operand::quote_shell_operand(word.as_literal().unwrap()))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .map_or_else(|| Word::new(vec![WordPart::Unknown]), Word::literal);
    ctx.nest_exec(
        builder,
        &npm_shell_argv(ctx, shell, source),
        ctx.runtime_cwd,
        None,
        provenance,
    );
    true
}

fn npm_uses_cmd(ctx: &InvocationCtx<'_>, shell: &str) -> bool {
    ctx.nest.path_platform == effinterp_proto::PathPlatform::Windows
        && shell.rsplit('\\').next().is_some_and(|name| {
            name.eq_ignore_ascii_case("cmd.exe") || name.eq_ignore_ascii_case("cmd")
        })
}

fn npm_shell_argv(ctx: &InvocationCtx<'_>, shell: &str, mut source: Word) -> Vec<Word> {
    let mut argv = vec![Word::literal(shell)];
    if npm_uses_cmd(ctx, shell) {
        argv.extend(["/d", "/s", "/c"].map(Word::literal));
        if let Some(text) = source.as_literal() {
            source = Word::literal(format!("\"{text}\""));
        }
    } else {
        argv.push(Word::literal("-c"));
    }
    argv.push(source);
    argv
}

fn unobserved_script_shell(builder: &mut PlanBuilder, ctx: &InvocationCtx<'_>) {
    crate::models::common::runtime_unobserved_input(
        builder,
        ctx,
        "$SCRIPT_SHELL",
        effinterp_proto::ExecutionInputRole::UnexpectedSelected,
        effinterp_proto::ExecutionPhase::PackageHook,
        effinterp_proto::ExecutionSelector::RuntimeOption {
            option: "--script-shell".into(),
        },
        effinterp_proto::ExecutionInputReason::Ambiguous,
    );
}

fn has_unsupported_package_selection(
    ctx: &InvocationCtx<'_>,
    manager: &str,
    script_index: Option<usize>,
) -> bool {
    let separator = ctx
        .argv
        .iter()
        .position(|word| word.as_literal() == Some("--"))
        .unwrap_or(ctx.argv.len());
    let option_end = script_index.unwrap_or(separator).min(separator);
    let selection_words: Vec<_> = ctx.argv[1..option_end]
        .iter()
        .filter_map(|word| word.as_literal())
        .collect();
    // pnpm reads `--if-present` as a run option.
    let lifecycle_selection = selection_words.contains(&"--ignore-scripts")
        || (manager != "pnpm" && selection_words.contains(&"--if-present"));
    let workspace_selection = selection_words.into_iter().any(|word| match manager {
        "pnpm" => {
            matches!(
                word,
                "-r" | "--recursive" | "-F" | "--filter" | "-w" | "--workspace-root"
            ) || word.starts_with("--filter=")
        }
        "yarn" => matches!(word, "workspace" | "workspaces"),
        "bun" => {
            matches!(word, "-F" | "--filter" | "--workspaces") || word.starts_with("--filter=")
        }
        _ => false,
    });
    lifecycle_selection || workspace_selection
}

/// pnpm's silent mode changes reporting, and `--if-present` only turns a
/// missing script into a no-op.
fn is_neutral_run_option(manager: &str, word: &str) -> bool {
    manager == "pnpm" && matches!(word, "-s" | "--silent" | "--if-present")
}

/// Runs `argv[index..]` as the command `pnpm exec` or `yarn run` falls back
/// to: a binary from the project's `node_modules/.bin`, then PATH.
fn local_binary(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    mgr: &str,
    index: usize,
) {
    builder.declare_coverage(Domain::new("process"), CoverageLevel::Partial);
    builder.boundary(Boundary {
        reason: BoundaryReason::MODEL_COVERAGE,
        class: BoundaryClass::Unmodeled,
        scope: BoundaryScope::Invocation,
        affected_resource: None,
        callee: None,
        domains: vec![Domain::new("process")],
        provenance: vec![model_node],
        limit: None,
        detail: Some(format!(
            "{mgr} searches node_modules/.bin, which is not observed, before PATH"
        )),
    });
    let provenance = (index..ctx.argv.len())
        .map(|index| ctx.argv_provenance_at(builder, index))
        .collect::<Vec<_>>();
    ctx.nest_exec(
        builder,
        &ctx.argv[index..],
        ctx.runtime_cwd,
        Some(&provenance),
        &[model_node],
    );
}

/// Runs `yarn <command> ...` as `yarn run <command> ...`, as a generation
/// without that command does: Yarn Classic 1.22 has no `dlx`, so `yarn dlx
/// ...` runs the project script `dlx`, and Yarn Berry has no `owner`.
pub(super) fn yarn_run_script(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
) {
    let argv = [ctx.argv[0].clone(), Word::literal("run")]
        .into_iter()
        .chain(ctx.argv[1..].iter().cloned())
        .collect::<Vec<_>>();
    let provenance = [0, 1]
        .into_iter()
        .chain(1..ctx.argv.len())
        .map(|index| ctx.argv_provenance_at(builder, index))
        .collect::<Vec<_>>();
    let ctx = InvocationCtx {
        argv: &argv,
        stdin: ctx.stdin,
        argv_provenance: Some(&provenance),
        cwd: ctx.cwd,
        cwd_resource: ctx.cwd_resource.clone(),
        runtime_cwd: ctx.runtime_cwd,
        scope: ctx.scope,
        cwd_node: ctx.cwd_node,
        nest: ctx.nest,
        depth: ctx.depth,
        model_stack: ctx.model_stack.clone(),
    };
    PkgMgr.apply(builder, &ctx, model_node);
}

/// Records a package script the model cannot resolve and lowers process coverage.
pub(super) fn unresolved_package_script(
    builder: &mut PlanBuilder,
    model_node: ProvenanceRef,
    detail: String,
) {
    builder.declare_coverage(Domain::new("process"), CoverageLevel::Partial);
    builder.boundary(Boundary {
        reason: BoundaryReason::UNRESOLVED_PACKAGE_SCRIPT,
        class: BoundaryClass::Unresolved,
        scope: BoundaryScope::Invocation,
        affected_resource: None,
        callee: None,
        domains: vec![Domain::new("process")],
        provenance: vec![model_node],
        limit: None,
        detail: Some(detail),
    });
}
