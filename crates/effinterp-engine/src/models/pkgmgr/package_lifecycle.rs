use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, Domain, ExecutionContent,
    ExecutionEdgeKind, ExecutionInputReason, ExecutionInputRole, ExecutionPhase,
    ExecutionSelection, ExecutionSelector, ProvenanceRef, ResourceExpr, ResourceIdentity,
};

use super::npm_project::{NpmDirectory, npm_local_prefix, npm_projects};
use super::package_install::bun_package_operand_index;
use super::package_scripts::package_script_subject;
use crate::SourcePurpose;
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::artifact::{NpmOptions, NpmSetting};
use crate::models::common::{arg_effect, program_output_attrs};
use crate::nest::{SourceResolution, Transition};
use crate::value::unresolved_resource;
use crate::word::Word;

/// Selects project lifecycle hooks for install and version before the
/// manager's generic effects. Dependency hooks remain behind a boundary.
pub(super) fn package_mutation_lifecycle(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    mgr: &str,
    sub: &str,
    sub_index: usize,
    npm_ci: bool,
) {
    let install_selector = match mgr {
        "npm" => Some("npm-install-lifecycle@1"),
        "pnpm" => Some("pnpm-install-lifecycle@1"),
        "yarn" => Some("yarn-install-lifecycle@1"),
        _ => None,
    };
    if let Some(selector) =
        install_selector.filter(|_| matches!(sub, "" | "install" | "i") || npm_ci)
    {
        let project = mgr == "npm" && !sub.is_empty() && npm_installs_project(ctx, sub_index);
        project_package_lifecycle_inputs(
            builder,
            ctx,
            model_node,
            mgr,
            &[
                "preinstall",
                "install",
                "postinstall",
                "prepublish",
                "preprepare",
                "prepare",
                "postprepare",
            ],
            ("install", selector, install_control_files(mgr)),
            project,
            None,
        );
    } else if mgr == "npm" && sub == "version" && npm_versions_project(ctx, sub_index) {
        project_package_lifecycle_inputs(
            builder,
            ctx,
            model_node,
            mgr,
            &["preversion", "version", "postversion"],
            ("version", "npm-version-lifecycle@1", &[]),
            true,
            None,
        );
    } else if mgr == "bun"
        && sub_index == 1
        && matches!(sub, "install" | "i")
        && bun_installs_project(ctx, sub_index)
    {
        // Bun runs the project's own install and prepare scripts; a
        // dependency's only when `trustedDependencies` admits it, which
        // the install boundary below keeps. Whether an add or a named
        // install runs the root's is not established, so it stays under
        // that boundary too.
        project_package_lifecycle_inputs(
            builder,
            ctx,
            model_node,
            mgr,
            &[
                "preinstall",
                "install",
                "postinstall",
                "preprepare",
                "prepare",
                "postprepare",
            ],
            (
                "install",
                "bun-install-lifecycle@1",
                install_control_files(mgr),
            ),
            true,
            None,
        );
    }
}

/// The files an install of the project takes its code from: the manifest,
/// whose scripts it runs, and the manager's lockfiles, which pin the
/// packages whose install scripts it runs.
fn install_control_files(manager: &str) -> &'static [&'static str] {
    match manager {
        "npm" => &["package.json", "package-lock.json", "npm-shrinkwrap.json"],
        "pnpm" => &["package.json", "pnpm-lock.yaml"],
        "yarn" => &["package.json", "yarn.lock"],
        "bun" => &["package.json", "bun.lock", "bun.lockb"],
        _ => &["package.json"],
    }
}

/// Whether `npm install` or `npm ci` may install the project itself. npm 11
/// runs the root package's install lifecycle only then: when no package is
/// named and the install is not global. It first drops an operand that
/// resolves to its own prefix, so `npm install .` is bare. An operand that
/// may be an unresolved option's value may leave the install bare.
fn npm_installs_project(ctx: &InvocationCtx<'_>, sub_index: usize) -> bool {
    let parsed = crate::models::artifact::npm_options(ctx, 1);
    let prefix = NpmDirectory::from_operand(ctx, npm_local_prefix(&parsed));
    let prefix_cwd = prefix.context(ctx).runtime_cwd;
    !parsed.global()
        && parsed
            .operands
            .iter()
            .filter(|index| **index > sub_index)
            .all(|&index| {
                parsed.maybe_value(index)
                    || ctx.argv[index].as_literal().is_some_and(|operand| {
                        prefix_cwd.is_some()
                            && prefix_cwd
                                == NpmDirectory::from_operand(ctx, Some(operand))
                                    .context(ctx)
                                    .runtime_cwd
                    })
            })
}

/// Whether `npm version` may bump the root package, which runs its version
/// lifecycle: one new-version operand.
fn npm_versions_project(ctx: &InvocationCtx<'_>, sub_index: usize) -> bool {
    let parsed = crate::models::artifact::npm_options(ctx, 1);
    let operands: Vec<usize> = parsed
        .operands
        .iter()
        .copied()
        .filter(|index| *index > sub_index)
        .collect();
    !operands.is_empty()
        && operands
            .iter()
            .filter(|index| !parsed.maybe_value(**index))
            .count()
            <= 1
}

/// Whether a Bun option relocates the package it acts on: another
/// directory, a global install or a workspace filter.
pub(super) fn bun_relocates(word: &str) -> bool {
    matches!(word, "-g" | "--global" | "--cwd" | "-F" | "--filter")
        || word.starts_with("--cwd=")
        || word.starts_with("--filter=")
}

/// Whether `bun install` installs the project itself: it names no package,
/// counting option values as values, and no option relocates it.
fn bun_installs_project(ctx: &InvocationCtx<'_>, sub_index: usize) -> bool {
    bun_package_operand_index(ctx, sub_index) == 0
        && !ctx.argv[sub_index + 1..]
            .iter()
            .filter_map(Word::as_literal)
            .any(bun_relocates)
}

/// `npm rebuild` runs the install scripts of the packages it rebuilds, all
/// of them when none is named, and relinks their binaries. npm 11 passes the
/// project prefix to Arborist even with workspace filters. Arborist runs
/// `prepare` only for linked packages, so dependency scripts stay a boundary.
pub(super) fn npm_rebuild(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    sub_index: usize,
) {
    let parsed = crate::models::artifact::npm_options(ctx, 1);
    let project = !parsed.global()
        && parsed
            .operands
            .iter()
            .filter(|index| **index > sub_index)
            .all(|index| parsed.maybe_value(*index));
    if project {
        project_package_lifecycle_inputs(
            builder,
            ctx,
            model_node,
            "npm",
            &["preinstall", "install", "postinstall"],
            ("rebuild", "npm-rebuild-lifecycle@1", &[]),
            true,
            None,
        );
    }
    arg_effect(
        builder,
        ctx,
        model_node,
        sub_index as u32,
        "filesystem.write",
        unresolved_resource("filesystem"),
        program_output_attrs(),
    );
    let (reason, scope, domains, detail) = if parsed.setting("ignore-scripts") == NpmSetting::Proven
    {
        (
            BoundaryReason::MODEL_COVERAGE,
            BoundaryScope::Invocation,
            &["filesystem"][..],
            "npm rebuild relinks binaries and writes unenumerated paths",
        )
    } else {
        (
            BoundaryReason::PACKAGE_SCRIPTS,
            BoundaryScope::Environment,
            &["filesystem", "process", "environment", "network"][..],
            "npm rebuild runs dependency install scripts (arbitrary code) and writes unenumerated paths",
        )
    };
    builder.boundary(Boundary {
        reason,
        class: BoundaryClass::Unmodeled,
        scope,
        affected_resource: None,
        callee: None,
        domains: domains.iter().map(|domain| Domain::new(*domain)).collect(),
        provenance: vec![model_node],
        limit: None,
        detail: Some(detail.into()),
    });
}

/// The `ignore-scripts` a project `.npmrc` in the runtime cwd sets, under a
/// strict reading rather than npm's ini decoder. Lines are trimmed of spaces,
/// tabs and carriage returns only; blank lines and lines starting with `;` or
/// `#` are skipped, a `[section]` header of plain characters ends the
/// top-level settings, a key without `=` is true, and the last plain
/// top-level assignment wins. A key that is not plain (anything outside
/// letters, digits, `_.:/@-` and internal spaces or tabs, or any non-ASCII
/// character) may decode to `ignore-scripts`, so it leaves the whole file
/// unproven. A quoted or escaped value, a case variant, or a value other
/// than `true` or `false` leaves the setting unproven until a later plain
/// assignment.
fn project_npmrc_ignore_scripts(builder: &mut PlanBuilder, ctx: &InvocationCtx<'_>) -> NpmSetting {
    let Some((_, bytes)) =
        crate::models::artifact::observe_package_data_file(builder, ctx, ".npmrc")
    else {
        return NpmSetting::Unset;
    };
    let text = String::from_utf8_lossy(&bytes);
    let trim = |text: &str| text.trim_matches([' ', '\t', '\r']).to_string();
    let plain = |text: &str| {
        text.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.:/@- \t".contains(&byte))
    };
    let mut setting = NpmSetting::Unset;
    let mut section = false;
    for line in text.split('\n') {
        let line = trim(line);
        if line.is_empty() || line.starts_with([';', '#']) {
            continue;
        }
        if let Some(header) = line
            .strip_prefix('[')
            .and_then(|line| line.strip_suffix(']'))
            && plain(header)
        {
            section = true;
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .map_or((line.as_str(), None), |(key, value)| (key, Some(value)));
        if !plain(key) {
            return NpmSetting::Unproven;
        }
        let key = trim(key);
        if section || !key.eq_ignore_ascii_case("ignore-scripts") {
            continue;
        }
        setting = match value {
            _ if key != "ignore-scripts" => NpmSetting::Unproven,
            None => NpmSetting::Proven,
            Some(value) if value.contains(['"', '\'', '\\']) => NpmSetting::Unproven,
            Some(value) => {
                match trim(value.split([';', '#']).next().unwrap_or_default()).as_str() {
                    "true" => NpmSetting::Proven,
                    "false" => NpmSetting::False,
                    _ => NpmSetting::Unproven,
                }
            }
        };
    }
    setting
}

pub(super) fn npm_ignore_scripts(
    builder: &mut PlanBuilder,
    config: &InvocationCtx<'_>,
    options: &NpmOptions,
) -> NpmSetting {
    match options.setting("ignore-scripts") {
        NpmSetting::Unset => {
            match crate::models::artifact::npm_environment_setting(config, "ignore-scripts") {
                NpmSetting::Unset
                    if !options.global() && !config.nest.source_resolution_disabled.get() =>
                {
                    project_npmrc_ignore_scripts(builder, config)
                }
                setting => setting,
            }
        }
        setting => setting,
    }
}

/// Whether a pnpm or Yarn command line sets `ignore-scripts`: only a bare
/// `--ignore-scripts` or `--ignore-scripts=true` proves it; any other word
/// naming it, or a symbolic word, leaves it unproven.
fn manager_ignore_scripts(ctx: &InvocationCtx<'_>) -> NpmSetting {
    let mut setting = NpmSetting::Unset;
    for (index, word) in ctx.argv.iter().enumerate().skip(1) {
        let Some(word) = word.as_literal() else {
            return NpmSetting::Unproven;
        };
        if word == "--" {
            break;
        }
        let next = ctx.argv.get(index + 1).and_then(Word::as_literal);
        setting = match word {
            "--ignore-scripts" if !matches!(next, Some("true" | "false")) => NpmSetting::Proven,
            "--ignore-scripts=true" => NpmSetting::Proven,
            "--ignore-scripts=false" | "--no-ignore-scripts" => NpmSetting::False,
            _ if word.contains("ignore-scripts") => return NpmSetting::Unproven,
            _ => continue,
        };
    }
    setting
}

/// Follows the root package's `hooks` that a `lifecycle` command runs from
/// `package.json`: an npm, pnpm, Yarn or Bun install, npm's ci, version,
/// pack or rebuild, or Bun's pack. npm skips them only under a proven
/// `ignore-scripts`, read from the command line, the environment and an
/// observed project `.npmrc` in that order; Bun reads it from configuration
/// files that are not observed. When none of them decides it, a user or
/// global npmrc that is not observed still may: that possibility stays
/// recorded as an ambiguous input, and the hooks npm runs by default are
/// still followed when `project` says the command may run the root
/// package's lifecycle. `unread_project` names the control files whose
/// bytes an earlier step of this call may have left unread (an extraction,
/// a download), each then stated as project code the command runs.
#[allow(clippy::too_many_arguments)]
pub(super) fn project_package_lifecycle_inputs(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    manager: &str,
    hooks: &[&str],
    (lifecycle, selector, unread_project): (&str, &str, &[&str]),
    project: bool,
    npm_directories: Option<&[NpmDirectory]>,
) {
    if manager != "npm" {
        let setting = manager_ignore_scripts(ctx);
        let ambiguous =
            setting == NpmSetting::Unproven || (setting == NpmSetting::Unset && manager == "bun");
        if ambiguous {
            lifecycle_ignore_scripts_ambiguous(builder, ctx);
        }
        if setting != NpmSetting::Proven && (project || !ambiguous) {
            follow_lifecycle(
                builder,
                ctx,
                model_node,
                manager,
                hooks,
                (selector, unread_project),
                None,
            );
        }
        return;
    }

    let options = crate::models::artifact::npm_options(ctx, 1);
    let prefix = NpmDirectory::from_operand(ctx, npm_local_prefix(&options));
    let setting = if project {
        npm_ignore_scripts(builder, &prefix.context(ctx), &options)
    } else {
        match options.setting("ignore-scripts") {
            NpmSetting::Unset => {
                crate::models::artifact::npm_environment_setting(ctx, "ignore-scripts")
            }
            setting => setting,
        }
    };
    if setting != NpmSetting::Proven && project {
        let projects;
        let directories = if let Some(directories) = npm_directories {
            directories
        } else {
            projects = if options.selects_workspaces() && lifecycle == "version" {
                npm_projects(builder, ctx, model_node, 0, &options)
            } else if lifecycle == "version" && options.global() && !options.names("prefix") {
                vec![NpmDirectory::Unresolved]
            } else {
                vec![prefix]
            };
            &projects
        };
        for directory in directories {
            follow_lifecycle(
                builder,
                &directory.context(ctx),
                model_node,
                manager,
                hooks,
                (selector, unread_project),
                Some(&options),
            );
        }
    }
    // These gaps describe alternative readings of this call. Record them
    // after the selected projects and scripts so they do not stale listings
    // required by the established reading.
    if options.unresolved {
        builder.boundary(Boundary {
            reason: BoundaryReason::UNRECOGNIZED_ARGUMENTS,
            class: BoundaryClass::Unmodeled,
            scope: BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: ["filesystem", "network", "process"]
                .iter()
                .map(|domain| Domain::new(*domain))
                .collect(),
            provenance: vec![model_node],
            limit: None,
            detail: Some(format!(
                "npm options this reading does not understand may change the {lifecycle} lifecycle"
            )),
        });
    }
    if matches!(setting, NpmSetting::Unset | NpmSetting::Unproven) {
        lifecycle_ignore_scripts_ambiguous(builder, ctx);
    }
}

fn lifecycle_ignore_scripts_ambiguous(builder: &mut PlanBuilder, ctx: &InvocationCtx<'_>) {
    crate::models::common::runtime_unobserved_input(
        builder,
        ctx,
        "package.json",
        ExecutionInputRole::UnexpectedSelected,
        ExecutionPhase::PackageHook,
        ExecutionSelector::RuntimeOption {
            option: "ignore-scripts".to_string(),
        },
        ExecutionInputReason::Ambiguous,
    );
}

fn follow_lifecycle(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    manager: &str,
    hooks: &[&str],
    (selector, unread_project): (&str, &[&str]),
    options: Option<&NpmOptions>,
) {
    for file in unread_project {
        crate::models::build::unread_project_input(
            builder,
            ctx,
            model_node,
            0,
            ctx.resolve_fs_word(&Word::literal(*file)),
        );
    }
    let path = "package.json";
    let Some((namespace, resolved_path)) = crate::paths::join_source_path(ctx.runtime_cwd, path)
    else {
        if options.is_some() {
            crate::models::common::runtime_unobserved_input(
                builder,
                ctx,
                path,
                ExecutionInputRole::UnexpectedSelected,
                ExecutionPhase::PackageHook,
                ExecutionSelector::Convention {
                    name: selector.into(),
                },
                ExecutionInputReason::Ambiguous,
            );
        }
        return;
    };
    let mut input = ctx.nest.source_input(
        builder,
        path,
        SourcePurpose::InvocationInput,
        ExecutionContent::Unobserved {
            reason: ExecutionInputReason::ResolverUnavailable,
        },
        manager,
    );
    input.role = ExecutionInputRole::UnexpectedSelected;
    input.phase = ExecutionPhase::PackageHook;
    input.selector = ExecutionSelector::Convention {
        name: selector.to_string(),
    };
    input.selected = Some(ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath {
            path: resolved_path.clone(),
        },
    });
    input.selection = ExecutionSelection::Direct {
        request: path.to_string(),
    };
    let SourceResolution::Source {
        origin,
        source: manifest,
    } = ctx.nest.resolve_execution_input(
        builder,
        resolved_path,
        namespace,
        SourcePurpose::InvocationInput,
        input,
    )
    else {
        return;
    };
    let Ok(manifest) = serde_json::from_str::<serde_json::Value>(&manifest) else {
        ctx.nest.record_unsupported_source(builder, &origin);
        return;
    };
    let Some(scripts) = manifest
        .get("scripts")
        .and_then(|scripts| scripts.as_object())
    else {
        return;
    };
    for name in hooks {
        let Some(source) = scripts.get(*name).and_then(|source| source.as_str()) else {
            continue;
        };
        let Some(subject) = package_script_subject(builder, ctx, options, source.to_string())
        else {
            continue;
        };
        let source_cwd = crate::models::source_parent(&origin);
        ctx.nest.nest(
            builder,
            Transition::file(subject)
                .origin(origin.clone())
                .kind(ExecutionEdgeKind::PackageHook)
                .source_cwd(Some(source_cwd))
                .runtime_cwd(ctx.runtime_cwd)
                .cwd(ctx.cwd_resource.clone(), ctx.cwd_node),
            &[model_node],
            ctx.depth,
        );
    }
}
