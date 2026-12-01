//! Homebrew's cache directory from its selected installation and environment.

use effinterp_proto::{OsDialect, ProvenanceRef};

use super::CacheQueryInstallation;
use crate::builder::PlanBuilder;
use crate::models::{InvocationCtx, common::known_environment_value};

/// Ask for environment settings, without asserting that the query runs Homebrew.
pub(super) fn request_settings(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
) {
    for name in [
        "HOMEBREW_CACHE",
        "HOME",
        "XDG_CONFIG_HOME",
        "HOMEBREW_XDG_CONFIG_HOME",
    ] {
        known_environment_value(builder, ctx, node, name);
    }
    if ctx.os_dialect(builder) == OsDialect::Linux {
        for name in ["XDG_CACHE_HOME", "HOMEBREW_XDG_CACHE_HOME"] {
            known_environment_value(builder, ctx, node, name);
        }
    }
}

/// The literal no-operand cache query's output, only with established settings.
pub(super) fn printed_cache(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    installation: &CacheQueryInstallation<'_>,
) -> Option<String> {
    if installation.source_selected {
        return None;
    }
    let model = installation.certificate;
    if !homebrew_configuration_absent(builder, ctx, model, installation.path)? {
        return None;
    }
    if let Some(value) = known_environment_value(builder, ctx, model, "HOMEBREW_CACHE")?
        && !value.is_empty()
    {
        return absolute_directory(value);
    }
    let dialect = ctx.os_dialect(builder);
    if dialect == OsDialect::Linux {
        // bin/brew copies a nonempty XDG_CACHE_HOME over HOMEBREW_XDG_CACHE_HOME.
        let xdg = known_environment_value(builder, ctx, model, "XDG_CACHE_HOME");
        let brew_xdg = known_environment_value(builder, ctx, model, "HOMEBREW_XDG_CACHE_HOME");
        let root = match xdg?.filter(|value| !value.is_empty()) {
            Some(root) => Some(root),
            None => brew_xdg?.filter(|value| !value.is_empty()),
        };
        if let Some(root) = root {
            let root = absolute_directory(root)?;
            return Some(format!("{}/Homebrew", root.trim_end_matches('/')));
        }
    }
    let home = absolute_directory(known_environment_value(builder, ctx, model, "HOME")??)?;
    let suffix = match dialect {
        OsDialect::Macos => "Library/Caches/Homebrew",
        OsDialect::Linux => ".cache/Homebrew",
        _ => return None,
    };
    Some(format!("{}/{suffix}", home.trim_end_matches('/')))
}

fn absolute_directory(value: String) -> Option<String> {
    (value.starts_with('/') && !value.contains(['\n', '\r', '\0'])).then_some(value)
}

/// Homebrew reads these files after receiving the process environment.
fn homebrew_configuration_absent(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model: ProvenanceRef,
    path: &str,
) -> Option<bool> {
    let prefix = path.strip_suffix("/bin/brew")?;
    if !matches!(
        (ctx.os_dialect(builder), prefix),
        (OsDialect::Macos, "/opt/homebrew" | "/usr/local")
            | (OsDialect::Linux, "/home/linuxbrew/.linuxbrew")
    ) {
        return None;
    }
    let xdg = known_environment_value(builder, ctx, model, "XDG_CONFIG_HOME")?;
    let brew_xdg = known_environment_value(builder, ctx, model, "HOMEBREW_XDG_CONFIG_HOME")?;
    let user = match xdg
        .filter(|value| !value.is_empty())
        .or(brew_xdg.filter(|value| !value.is_empty()))
    {
        Some(xdg) => format!(
            "{}/homebrew",
            absolute_directory(xdg)?.trim_end_matches('/')
        ),
        None => {
            let home = absolute_directory(known_environment_value(builder, ctx, model, "HOME")??)?;
            format!("{}/.homebrew", home.trim_end_matches('/'))
        }
    };
    let paths = [
        "/etc/homebrew/brew.env".to_string(),
        format!("{prefix}/etc/homebrew/brew.env"),
        format!("{user}/brew.env"),
    ];
    let mut missing = true;
    for path in &paths {
        missing &= crate::models::cache_query::setting_file_absent(builder, ctx, path);
    }
    Some(missing)
}
