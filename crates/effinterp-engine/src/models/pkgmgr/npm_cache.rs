//! What `npm config get cache` prints: the folder of npm's cache.
//!
//! npm layers its configuration: command-line options over `npm_config_*`
//! environment variables, over the project, user, global and builtin npmrc
//! files, over the default `~/.npm`. The global and builtin files lie where
//! npm itself is installed, so only a command-line `--cache` or the
//! environment establishes the folder; otherwise it stays unstated. npm
//! expands `${VAR}` in a value and resolves it as a path: a leading `~/`
//! below the home folder, anything else against the working directory.

use effinterp_proto::{OsDialect, ProvenanceRef, ResourceExpr};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::artifact::{NpmOptions, npm_options};
use crate::models::common::known_environment_value;
use crate::program_roles::folder_printer::prints_cache;

/// The folder `npm config get cache` prints, when the command line or the
/// environment sets it. `model_node` is the PATH certificate, or the launch
/// when no observation selected a file.
pub(in crate::models) fn printed_cache(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
) -> Option<String> {
    let options = cache_options(ctx)?;
    if !matches!(ctx.os_dialect(builder), OsDialect::Linux | OsDialect::Macos) {
        return None;
    }
    let value = cache_setting(builder, ctx, model_node, &options)?;
    if value.is_empty() || value.contains("${") {
        return None;
    }
    if let Some(rest) = value.strip_prefix("~/") {
        let home = known_environment_value(builder, ctx, model_node, "HOME")??;
        return home
            .starts_with('/')
            .then(|| crate::paths::normalize_path(&format!("{home}/{rest}")));
    }
    crate::paths::join_file(ctx.cwd.filter(|cwd| cwd.starts_with('/')), &value)
}

fn cache_setting(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
    options: &NpmOptions,
) -> Option<String> {
    match options.value("cache") {
        Some(word) => Some(word.as_literal()?.to_owned()),
        None => environment_cache(builder, ctx, node),
    }
}

/// Ask for environment settings, without asserting that the query runs npm.
pub(in crate::models) fn request_settings(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
) {
    if let Some(options) = cache_options(ctx)
        && cache_setting(builder, ctx, node, &options).is_some_and(|value| value.starts_with("~/"))
    {
        known_environment_value(builder, ctx, node, "HOME");
    }
}

/// The `cache` setting of npm's environment. npm reads every nonempty
/// `npm_config_*` variable, its name matched case-insensitively. Both usual
/// spellings are asked for when unknown, and every known variable naming the
/// key must agree.
fn environment_cache(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
) -> Option<String> {
    let lower = known_environment_value(builder, ctx, model_node, "npm_config_cache");
    let upper = known_environment_value(builder, ctx, model_node, "NPM_CONFIG_CACHE");
    let mut values = vec![lower?, upper?];
    for name in ctx.nest.environment_names() {
        if name.len() == 16 && name.eq_ignore_ascii_case("npm_config_cache") {
            match ctx.environment_value(&name) {
                Some(ResourceExpr::Literal { value }) => values.push(Some(value)),
                _ => return None,
            }
        }
    }
    let mut set = values
        .into_iter()
        .flatten()
        .filter(|value| !value.is_empty());
    let value = set.next()?;
    set.all(|other| other == value).then_some(value)
}

/// Match npm's parsed operand form against the registered cache query.
pub(in crate::models) fn is_cache_query(ctx: &InvocationCtx) -> bool {
    cache_options(ctx).is_some()
}

fn cache_options(ctx: &InvocationCtx) -> Option<NpmOptions> {
    let options = npm_options(ctx, 1);
    let operands = options
        .operands
        .iter()
        .map(|&index| ctx.argv[index].as_literal())
        .collect::<Option<Vec<_>>>()?;
    (prints_cache("npm", &operands) && options.sets_only(&["cache", "loglevel"])).then_some(options)
}
