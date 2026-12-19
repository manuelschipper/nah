//! Removal requests name packages even when their installed paths are unknown.

use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, Domain, ProvenanceRef,
};

use super::package_options::{
    BUN_GLOBAL, BUN_IGNORE_SCRIPTS, BUN_NON_REMOVING, BUN_REMOVAL_COMMANDS, BUN_REMOVAL_FLAGS,
    NPM_REMOVAL_COMMANDS, PIP_NON_REMOVING, PIP_REMOVAL_COMMANDS, PIP_REMOVAL_FLAGS,
    PNPM_REMOVAL_COMMANDS, PNPM_REMOVAL_FLAGS, YARN_GLOBAL_PREFIX, YARN_NON_REMOVING,
    YARN_REMOVAL_COMMANDS, YARN_REMOVAL_FLAGS, pnpm_boolean_key, pnpm_boolean_option,
};
use super::requested_package_attrs;
use super::yarn_generation::{YarnGeneration, yarn_generation};
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::args::{pflag_bool, scan, scan_pflag};
use crate::models::artifact::{NpmOptions, NpmSetting, npm_environment_setting};
use crate::models::common::{Attrs, arg_effect, unrecognized_arguments_boundary};
use crate::value::unresolved_resource;
use crate::word::Word;

const REMOVAL_DOMAINS: &[&str] = &["filesystem", "process"];

/// Emit one removal effect per requested operand so each cites its argv word.
pub(super) fn record_package_removal<'a>(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    node: ProvenanceRef,
    operands: impl IntoIterator<Item = (u32, &'a Word)>,
    script_detail: Option<&str>,
) {
    let mut requested = false;
    for (index, package) in operands {
        requested = true;
        arg_effect(
            builder,
            ctx,
            node,
            index,
            "filesystem.delete",
            unresolved_resource("filesystem"),
            requested_package_attrs(package.as_literal()),
        );
    }
    if let Some(detail) = script_detail.filter(|_| requested) {
        builder.boundary(Boundary {
            reason: BoundaryReason::PACKAGE_SCRIPTS,
            class: BoundaryClass::Unmodeled,
            scope: BoundaryScope::Environment,
            affected_resource: None,
            callee: None,
            domains: REMOVAL_DOMAINS
                .iter()
                .map(|domain| Domain::new(*domain))
                .collect(),
            provenance: vec![node],
            limit: None,
            detail: Some(detail.into()),
        });
    }
}

/// npm's nopt reading leaves the uninstall alias and packages among the operands.
pub(super) fn npm_global_package_removal(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    node: ProvenanceRef,
    npm: &NpmOptions,
    sub: &str,
    sub_index: usize,
) -> bool {
    if !NPM_REMOVAL_COMMANDS.contains(&sub) || !npm.requests_global(ctx) {
        return false;
    }
    npm.report_unresolved(builder, node);
    if npm.setting("dry-run") != NpmSetting::Proven && npm.setting("help") != NpmSetting::Proven {
        record_package_removal(
            builder,
            ctx,
            node,
            npm.operands
                .iter()
                .copied()
                // An unread option could consume the next word, or npm may
                // read it as a package. Keep the possible removal.
                .filter(|&index| index > sub_index)
                .map(|index| (index as u32, &ctx.argv[index])),
            None,
        );
    }
    true
}

/// pnpm and Bun remove globally with a flag. Yarn Classic uses the `global` command.
pub(super) fn node_global_package_removal(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    node: ProvenanceRef,
    manager: &str,
) -> bool {
    let flags = match manager {
        "pnpm" => &PNPM_REMOVAL_FLAGS,
        "yarn" => &YARN_REMOVAL_FLAGS,
        "bun" => &BUN_REMOVAL_FLAGS,
        _ => return false,
    };
    let parsed = scan_pflag(ctx.argv, flags);
    let (mut global, mut help, mut version, mut lockfile_only) = (None, None, None, None);
    let mut boolean_values = Vec::new();
    if manager == "pnpm" {
        for flag in &parsed.flags {
            let Some(key) = pnpm_boolean_key(flag.name) else {
                continue;
            };
            let setting = match key {
                "global" => &mut global,
                "help" => &mut help,
                "version" => &mut version,
                "lockfile-only" => &mut lockfile_only,
                _ => continue,
            };
            let value = pnpm_boolean_option(ctx.argv, flag.index as usize, key).or_else(|| {
                // nopt also accepts short options in a cluster.
                (key == "global" && !flag.name.starts_with("--"))
                    .then(|| pflag_bool(flag.value.as_ref()).map(|value| (1, value)))
                    .flatten()
            });
            // An unread global setting cannot erase an earlier request.
            // An unread display or lockfile setting cannot prove a no-op.
            if value.is_some() || key != "global" {
                *setting = value.map(|(_, enabled)| enabled);
            }
            if value.is_some_and(|(width, _)| width == 2) {
                boolean_values.push(flag.index + 1);
            }
        }
    }
    let mut operands = parsed
        .operands
        .iter()
        .filter(|(index, _)| !boolean_values.contains(index));
    let first = operands.next().and_then(|(_, word)| word.as_literal());
    let removes_globally = match manager {
        "pnpm" => {
            global.unwrap_or_else(|| npm_environment_setting(ctx, "global") == NpmSetting::Proven)
                && first.is_some_and(|verb| PNPM_REMOVAL_COMMANDS.contains(&verb))
        }
        "yarn" => {
            first.is_some_and(|verb| YARN_GLOBAL_PREFIX.contains(&verb))
                && operands
                    .next()
                    .and_then(|(_, word)| word.as_literal())
                    .is_some_and(|verb| YARN_REMOVAL_COMMANDS.contains(&verb))
                && yarn_generation(builder, ctx) != Some(YarnGeneration::Berry)
        }
        "bun" => {
            first.is_some_and(|verb| BUN_REMOVAL_COMMANDS.contains(&verb))
                && parsed.pflag_enabled(BUN_GLOBAL)
        }
        _ => false,
    };
    if !removes_globally {
        return false;
    }
    unrecognized_arguments_boundary(builder, node, REMOVAL_DOMAINS, &parsed.unknown_flags);
    let non_removing = match manager {
        "pnpm" => {
            [help, version, lockfile_only].contains(&Some(true))
                && parsed.unknown_flags.is_empty()
                && ctx.argv.iter().all(|word| word.as_literal().is_some())
        }
        "bun" => parsed.proves_literal_switch(ctx.argv, BUN_NON_REMOVING),
        _ => parsed.proves_literal_switch(ctx.argv, YARN_NON_REMOVING),
    };
    if !non_removing {
        record_package_removal(
            builder,
            ctx,
            node,
            operands
                .filter(|(index, _)| !parsed.may_be_unknown_option_value(ctx.argv, *index))
                .copied(),
            (manager == "bun" && !parsed.proves_literal_switch(ctx.argv, BUN_IGNORE_SCRIPTS))
                .then_some("Bun global removal can run package lifecycle scripts"),
        );
    }
    true
}

/// The uninstall verb after pip's global options and their values.
pub(super) fn pip_uninstall_command<'a>(ctx: &'a InvocationCtx<'_>) -> Option<(usize, &'a str)> {
    let parsed = scan(ctx.argv, &PIP_REMOVAL_FLAGS);
    let &(index, verb) = parsed.operands.first()?;
    let verb = verb
        .as_literal()
        .filter(|verb| PIP_REMOVAL_COMMANDS.contains(verb))?;
    Some((index as usize, verb))
}

/// The literal packages selected by pip's uninstall, excluding option values.
pub(super) fn pip_uninstall_package_attrs(ctx: &InvocationCtx<'_>, sub_index: usize) -> Attrs {
    let (prefix, command) = ctx.argv.split_at(sub_index);
    let parsed = scan(command, &PIP_REMOVAL_FLAGS);
    // Optparse starts over at the subcommand, including its option separator.
    if parsed.proves_literal_switch(command, PIP_NON_REMOVING)
        || scan(prefix, &PIP_REMOVAL_FLAGS).proves_literal_switch(prefix, PIP_NON_REMOVING)
    {
        return Attrs::new();
    }
    requested_package_attrs(
        parsed
            .operands
            .into_iter()
            .filter_map(|(_, word)| word.as_literal()),
    )
}
