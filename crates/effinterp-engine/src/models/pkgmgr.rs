//! Package-manager dispatch. Installs write paths the model cannot enumerate
//! and may run maintainer or setup scripts behind an explicit boundary.

mod apt_fetch;
mod bun_cwd;
mod chocolatey;
mod composer_plugins;
pub(super) mod npm_cache;
pub(super) mod npm_project;
mod package_binary;
mod package_index;
mod package_install;
mod package_lifecycle;
mod package_options;
mod package_publication;
mod package_removal;
mod package_runners;
mod package_scripts;
pub(super) mod pip_cache;
mod pip_install;
pub(super) mod pnpm_store;
mod remote_package;
mod scoop;
pub(super) mod uv_cache;
mod uv_install;
mod winget;
pub(super) mod yarn_cache;
mod yarn_generation;

pub(crate) use self::composer_plugins::composer_plugin_inputs;
pub use self::package_binary::{PACKAGE_BINARY_INFERENCE_MODEL, PACKAGE_LAUNCH_MODELS};
pub(crate) use self::package_binary::{
    PackageBinary, package_operand_binary, unestablished_package_child,
};
pub(crate) use self::remote_package::{remote_package_execution, remote_package_spec};
pub(super) use self::uv_install::with_uv_requested_packages;

use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain,
    ExecutionInputReason, ExecutionInputRole, ExecutionPhase, ExecutionSelector, ProvenanceRef,
};

use self::apt_fetch::apt_fetch_dispatch;
use self::bun_cwd::bun_cwd_dispatch;
pub(super) use self::package_index::record_runner_option_downloads;
use self::package_index::{node_install_registry, record_package_index_download};
use self::package_install::package_install_effects;
use self::package_lifecycle::{npm_rebuild, package_mutation_lifecycle};
use self::package_options::package_manager_prefix;
pub(super) use self::package_options::pnpm_boolean_option;
use self::package_publication::{
    bun_pack, mark_package_publication_access, npm_publication_dispatch,
};
use self::package_removal::{
    node_global_package_removal, npm_global_package_removal, pip_uninstall_command,
};
use self::package_runners::{bun_x_dispatch, package_runner_dispatch};
pub(super) use self::package_scripts::package_script_subject;
use self::package_scripts::{package_script_dispatch, yarn_run_script};
pub(super) use self::pip_install::local_python_project_inputs;
use self::yarn_generation::{YarnGeneration, yarn_generation};
use crate::builder::PlanBuilder;
use crate::models::common::Attrs;
use crate::models::{CommandModel, InvocationCtx};
use crate::program_roles::package_manager::{model_ecosystem, runs_manifest_scripts};
use crate::word::Word;

pub(crate) fn pkgmgr_models() -> Vec<Box<dyn CommandModel>> {
    vec![
        Box::new(PkgMgr),
        Box::new(winget::Winget),
        Box::new(chocolatey::Chocolatey),
        Box::new(scoop::Scoop),
    ]
}

/// Lists the literal package operands a manager was asked to act on.
pub(super) fn requested_package_attrs<'a>(operands: impl IntoIterator<Item = &'a str>) -> Attrs {
    let packages = operands
        .into_iter()
        .filter(|operand| !operand.is_empty())
        .map(|operand| AttrValue::String(operand.to_owned()))
        .collect::<Vec<_>>();
    if packages.is_empty() {
        return Attrs::new();
    }
    Attrs::from([("requested_packages".to_owned(), AttrValue::List(packages))])
}

struct PkgMgr;

/// node-semver's bound on a version's major, minor and patch numbers.
const SEMVER_MAX_COMPONENT: u64 = 9_007_199_254_740_991;

/// node-semver's bound on the length of a version string.
const SEMVER_MAX_LENGTH: usize = 256;

/// npm's subcommand: the first operand of its configuration reading, or a
/// later subcommand modeled here when the operands before it may be an
/// unresolved option's values.
fn npm_subcommand<'a>(
    ctx: &'a InvocationCtx<'_>,
    parsed: &super::artifact::NpmOptions,
) -> Option<(usize, &'a str)> {
    parsed
        .select(
            ctx,
            1,
            &[
                "publish",
                "unpublish",
                "owner",
                "author",
                "deprecate",
                "pack",
                "add",
                "install",
                "run",
                "run-script",
                "rum",
                "urn",
                "start",
                "stop",
                "restart",
                "test",
                "t",
                "tst",
                "rebuild",
                "rb",
                "i",
                "ci",
                "clean-install",
                "ic",
                "install-clean",
                "version",
                "uninstall",
                "unlink",
                "remove",
                "rm",
                "r",
                "un",
            ],
        )
        .or_else(|| {
            let index = *parsed.operands.first()?;
            Some((index, ctx.argv[index].as_literal()?))
        })
}

impl CommandModel for PkgMgr {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "pkg/manager@v1"
    }

    fn command_names(&self) -> &'static [&'static str] {
        super::registry::PACKAGE_MODEL_PROGRAMS
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let mgr =
            crate::exec::dispatch_program_name(&ctx.argv[0], ctx.os_dialect(builder)).unwrap_or("");
        // A case-folded or `.exe` spelling (`BUN`, `bun.exe`) reads the manifest
        // and keeps the script effects the same as `bun`; only a recognized
        // manager name folds, the launcher identity stays the original argv.
        let folded = crate::models::folded_program(mgr);
        // `pip3.13` is the pip Python installs beside `pip3`.
        let mgr = folded
            .as_deref()
            .filter(|folded| self.command_names().contains(folded))
            .or_else(|| crate::models::versioned_python_program(mgr))
            .filter(|name| self.command_names().contains(name))
            .unwrap_or(mgr);
        // pnpm's `pnpx` shim inserts `dlx` before its arguments and runs pnpm.
        if mgr == "pnpx" {
            let argv = [Word::literal("pnpm"), Word::literal("dlx")]
                .into_iter()
                .chain(ctx.argv[1..].iter().cloned())
                .collect::<Vec<_>>();
            let provenance = [0, 0]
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
            self.apply(builder, &ctx, model_node);
            return;
        }
        if matches!(mgr, "apt" | "apt-get") && apt_fetch_dispatch(builder, ctx, model_node) {
            return;
        }
        if mgr == "pnpm" && package_runner_dispatch(builder, ctx, model_node, mgr) {
            return;
        }
        // Bun's runtime inputs analyze `bun -e CODE` and `bun run -`; neither
        // names a package script or removal.
        if mgr == "bun"
            && (super::nodeexec::bun_eval_source(ctx).is_some()
                || super::nodeexec::bun_stdin_program(ctx))
        {
            return;
        }
        if matches!(mgr, "pnpm" | "yarn" | "bun")
            && node_global_package_removal(builder, ctx, model_node, mgr)
        {
            return;
        }
        if package_manager_prefix(self, builder, ctx, model_node, mgr) {
            return;
        }
        if mgr == "bun" && bun_cwd_dispatch(self, builder, ctx, model_node) {
            return;
        }
        let npm = (mgr == "npm").then(|| super::artifact::npm_options(ctx, 1));
        if let Some(options) = &npm
            && !options.boolean_operands.is_empty()
        {
            // nopt splits an attached non-boolean operand off before choosing
            // a subcommand. Both resulting words came from the same argument.
            let mut argv = Vec::new();
            let mut provenance = Vec::new();
            for (index, word) in ctx.argv.iter().enumerate() {
                let origin = ctx.argv_provenance_at(builder, index);
                if let Some((flag, operand)) = options.boolean_operands.get(&index) {
                    argv.extend([Word::literal(flag), operand.clone()]);
                    provenance.push(origin.clone());
                } else {
                    argv.push(word.clone());
                }
                provenance.push(origin);
            }
            let normalized = InvocationCtx {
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
            self.apply(builder, &normalized, model_node);
            return;
        }
        if mgr != "pnpm" && package_runner_dispatch(builder, ctx, model_node, mgr) {
            return;
        }
        if mgr == "bun" && bun_x_dispatch(builder, ctx, model_node) {
            return;
        }
        if let Some(options) = &npm {
            if options.rejects_workspaces()
                || npm_publication_dispatch(builder, ctx, model_node, options)
                || options.prints_only()
            {
                return;
            }
            let first_effect = builder.effects_len();
            if super::artifact::npm_artifact_dispatch(builder, ctx, model_node) {
                mark_package_publication_access(builder, first_effect);
                return;
            }
        }
        // `yarn owner` changes owners only in Yarn Classic. A Berry pin reads it
        // as the project script `owner`; unpinned, the Classic reading stays.
        if mgr == "yarn"
            && ctx.argv.get(1).and_then(Word::as_literal) == Some("owner")
            && yarn_generation(builder, ctx) == Some(YarnGeneration::Berry)
        {
            yarn_run_script(builder, ctx, model_node);
            return;
        }
        if mgr != "npm" {
            let first_effect = builder.effects_len();
            if super::artifact::literal_package_dispatch(builder, ctx, model_node) {
                mark_package_publication_access(builder, first_effect);
                return;
            }
        }
        // npm and pip can consume option values before the subcommand.
        let mut sub_index = 1;
        let mut sub = "";
        if let Some(found) = npm
            .as_ref()
            .and_then(|options| npm_subcommand(ctx, options))
            .or_else(|| {
                (model_ecosystem(mgr) == Some("pypi"))
                    .then(|| pip_uninstall_command(ctx))
                    .flatten()
            })
        {
            (sub_index, sub) = found;
        } else {
            let operands = npm
                .as_ref()
                .into_iter()
                .flat_map(|options| options.operands.iter().copied())
                .chain(if npm.is_none() {
                    1..ctx.argv.len()
                } else {
                    1..1
                });
            for index in operands {
                let operand = &ctx.argv[index];
                let Some(operand) = operand.as_literal() else {
                    crate::models::common::runtime_unobserved_input(
                        builder,
                        ctx,
                        "$SUBCOMMAND",
                        ExecutionInputRole::UnexpectedSelected,
                        ExecutionPhase::PackageHook,
                        ExecutionSelector::RuntimeOption {
                            option: "subcommand".into(),
                        },
                        ExecutionInputReason::Ambiguous,
                    );
                    continue;
                };
                if npm.is_some() || !operand.starts_with('-') {
                    sub_index = index;
                    sub = operand;
                    break;
                }
            }
        }

        if let Some(options) = &npm
            && npm_global_package_removal(builder, ctx, model_node, options, sub, sub_index)
        {
            return;
        }
        if mgr != "npm" && matches!(sub, "publish" | "unpublish") {
            builder.boundary(Boundary {
                reason: BoundaryReason::UNMODELED_SUBCOMMAND,
                class: BoundaryClass::Unmodeled,
                scope: BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: ["artifact", "filesystem", "network", "process"]
                    .iter()
                    .map(|domain| Domain::new(*domain))
                    .collect(),
                provenance: vec![model_node],
                limit: None,
                detail: Some(format!("{mgr} publication is unmodeled")),
            });
            return;
        }
        if sub.is_empty()
            && let Some(options) = &npm
        {
            options.report_unresolved(builder, model_node);
            return;
        }
        if sub == "version"
            && let Some(options) = &npm
            && !options.operands.iter().any(|&index| index > sub_index)
        {
            npm_project::npm_version_listing(builder, ctx, model_node, sub_index, options);
            return;
        }
        let npm_ci = mgr == "npm" && matches!(sub, "ci" | "clean-install" | "ic" | "install-clean");
        if npm_ci
            && npm.as_ref().is_some_and(|options| {
                use super::artifact::{NpmSetting, npm_environment_setting};
                options.global()
                    || (options.setting("global") == NpmSetting::Unset
                        && npm_environment_setting(ctx, "global") == NpmSetting::Proven)
            })
        {
            return;
        }
        let installs = matches!(
            sub,
            "install" | "add" | "i" | "reinstall" | "upgrade" | "dist-upgrade" | "update"
        ) || npm_ci
            || (model_ecosystem(mgr) == Some("pypi") && sub == "install")
            || (matches!(mgr, "pnpm" | "yarn") && sub.is_empty());
        // A literal registry names the server a node install asks for its
        // packages, whichever of its other options the model follows.
        if installs
            && matches!(mgr, "npm" | "pnpm" | "yarn")
            && let Some((index, url)) = node_install_registry(ctx.argv)
        {
            record_package_index_download(builder, ctx, model_node, index, url);
        }
        package_mutation_lifecycle(builder, ctx, model_node, mgr, sub, sub_index, npm_ci);
        if model_ecosystem(mgr) == Some("pypi") {
            pip_cache::record_pip_settings_writes(builder, ctx, model_node);
        }
        if mgr == "yarn" {
            yarn_cache::record_yarn_settings_writes(builder, ctx, model_node, sub_index);
        }
        if mgr == "pnpm" {
            pnpm_store::record_pnpm_settings_writes(builder, ctx, model_node, sub, sub_index);
        }
        if mgr == "bun"
            && sub_index == 1
            && sub == "pm"
            && ctx.argv.get(2).and_then(Word::as_literal) == Some("pack")
        {
            bun_pack(builder, ctx, model_node);
            return;
        } else if mgr == "npm" && matches!(sub, "rebuild" | "rb") {
            npm_rebuild(builder, ctx, model_node, sub_index);
            return;
        }
        let script_manager = runs_manifest_scripts(mgr);
        if package_script_dispatch(
            builder,
            ctx,
            model_node,
            mgr,
            sub,
            sub_index,
            script_manager,
        ) {
            return;
        }
        if !package_install_effects(builder, ctx, model_node, mgr, sub, sub_index, installs) {
            // Non-mutating subcommands (list, show, search, run, ...) — the
            // effect set is unknown; keep it honest rather than empty.
            builder.declare_coverage(Domain::new("process"), CoverageLevel::Partial);
            if script_manager {
                builder.declare_coverage(Domain::new("filesystem"), CoverageLevel::Partial);
                builder.declare_coverage(Domain::new("network"), CoverageLevel::Partial);
            }
            builder.boundary(Boundary {
                reason: BoundaryReason::UNMODELED_SUBCOMMAND,
                class: BoundaryClass::Unmodeled,
                scope: BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: if script_manager {
                    vec![
                        Domain::new("filesystem"),
                        Domain::new("network"),
                        Domain::new("process"),
                    ]
                } else {
                    vec![Domain::new("process"), Domain::new("network")]
                },
                provenance: vec![model_node],
                limit: None,
                detail: Some(format!("{mgr} {sub}")),
            });
        }
    }
}
