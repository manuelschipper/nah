//! The directories printed by Go's build and module cache queries.
//!
//! Go takes `GOCACHE` from the environment, else from its environment
//! configuration file (what `go env -w` writes: `$GOENV`, or `go/env` in the
//! user configuration folder). Unset there too, the cache is `go-build` in
//! the user cache folder (`go help cache`, `os.UserCacheDir`):
//! `$XDG_CACHE_HOME` or `~/.cache` on Linux, `~/Library/Caches` on macOS. The
//! folder is stated only where each of these is known; a variable the host
//! has not reported is asked for, so the next planning can answer it. Go's
//! own defaults file, `$GOROOT/go.env`, is not read: Go ships it setting only
//! `GOPROXY`, `GOSUMDB` and `GOTOOLCHAIN`. The module cache has the
//! same override order and defaults below the first established GOPATH.

use effinterp_proto::{OsDialect, ProvenanceRef};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::known_environment_value;

fn cache_environment_names(variable: &str, dialect: OsDialect) -> Vec<&str> {
    let mut names = vec![variable, "GOENV", "HOME"];
    if dialect == OsDialect::Linux {
        names.extend(["XDG_CACHE_HOME", "XDG_CONFIG_HOME"]);
    }
    names
}

/// Ask for environment settings, without asserting that the query runs Go.
pub(in crate::models) fn request_settings(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
) {
    let Some(variable) = ctx.argv.get(2).and_then(crate::word::Word::as_literal) else {
        return;
    };
    let dialect = ctx.os_dialect(builder);
    if !matches!(dialect, OsDialect::Linux | OsDialect::Macos) {
        return;
    }
    for name in cache_environment_names(variable, dialect) {
        known_environment_value(builder, ctx, node, name);
    }
    if variable == "GOMODCACHE" {
        known_environment_value(builder, ctx, node, "GOPATH");
        known_environment_value(builder, ctx, node, "GOROOT");
    }
}

/// The cache folder Go prints, when the environment, the
/// configuration file and the host's system establish it. `model_node` is
/// the PATH certificate, or the launch when no observation selected a file.
pub(in crate::models) fn printed_cache(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
) -> Option<String> {
    let [_, _, variable] = ctx.argv else {
        return None;
    };
    let variable = variable.as_literal()?;
    let dialect = ctx.os_dialect(builder);
    if !matches!(dialect, OsDialect::Linux | OsDialect::Macos) {
        return None;
    }
    let names = cache_environment_names(variable, dialect);
    // Every variable is read before any is judged, so that one planning
    // asks the host for all that are unknown.
    let values = names
        .iter()
        .map(|name| known_environment_value(builder, ctx, model_node, name))
        .collect::<Vec<_>>();
    let value = |name: &str| -> Option<Option<&str>> {
        let index = names.iter().position(|known| *known == name)?;
        let value = values[index].as_ref()?;
        // Go reads an empty variable as an unset one.
        Some(value.as_deref().filter(|value| !value.is_empty()))
    };
    let absolute = |path: &str| path.starts_with('/').then(|| path.to_owned());
    if let Some(cache) = value(variable)? {
        return absolute(cache);
    }
    // HOME is needed only where a folder defaults below it.
    let home = || value("HOME")?.and_then(absolute);
    // `os.UserConfigDir` and `os.UserCacheDir` reject a relative XDG folder.
    let xdg = |name: &str, default: &str| match value(name)? {
        Some(folder) => absolute(folder),
        None => Some(format!("{}/{default}", home()?)),
    };
    let configuration = match value("GOENV")? {
        Some("off") => None,
        // Go opens a relative GOENV from its working directory.
        Some(file) => Some(crate::paths::join_file(
            ctx.cwd.filter(|cwd| cwd.starts_with('/')),
            file,
        )?),
        None if dialect == OsDialect::Macos => {
            Some(format!("{}/Library/Application Support/go/env", home()?))
        }
        None => Some(format!("{}/go/env", xdg("XDG_CONFIG_HOME", ".config")?)),
    };
    if let Some(file) = &configuration
        && let Some(cache) = configured_go_variable(builder, ctx, file, variable)?
    {
        return absolute(&cache);
    }
    if variable == "GOMODCACHE" {
        let gopath = match known_environment_value(builder, ctx, model_node, "GOPATH")? {
            Some(gopath) if !gopath.is_empty() => Some(gopath),
            _ => match &configuration {
                Some(file) => configured_go_variable(builder, ctx, file, "GOPATH")?,
                None => None,
            },
        };
        // Go's default GOPATH is empty when HOME/go equals the runtime's
        // GOROOT. A known GOROOT override can establish the other reading.
        let gopath = match gopath {
            Some(gopath) => gopath,
            None => {
                let default = crate::paths::join_file(Some(&home()?), "go")?;
                let goroot = absolute(&known_environment_value(
                    builder, ctx, model_node, "GOROOT",
                )??)?;
                if default == crate::paths::normalize_path(&goroot) {
                    return None;
                }
                default
            }
        };
        let first = gopath.split(':').next()?;
        return crate::paths::join_file(absolute(first).as_deref(), "pkg/mod");
    }
    let user_cache = if dialect == OsDialect::Macos {
        format!("{}/Library/Caches", home()?)
    } else {
        xdg("XDG_CACHE_HOME", ".cache")?
    };
    Some(format!("{user_cache}/go-build"))
}

/// A variable in Go's environment configuration file: `Some(None)`
/// when the file is absent or sets no folder, `None` when its bytes are
/// unknown. Go keeps the last `KEY=VALUE` line for a key and trims the
/// value's surrounding space.
fn configured_go_variable(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    file: &str,
    variable: &str,
) -> Option<Option<String>> {
    let Some(source) = crate::models::cache_query::observed_setting_file(builder, ctx, file)?
    else {
        return Some(None);
    };
    Some(
        source
            .split('\n')
            .rev()
            .find_map(|line| {
                let (name, value) = line.split_once('=')?;
                (name == variable).then_some(value)
            })
            .map(str::trim)
            .filter(|cache| !cache.is_empty())
            .map(str::to_owned),
    )
}
