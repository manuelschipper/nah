//! The two npm configuration files pnpm reads from the installation of the
//! Node.js that runs it.
//!
//! pnpm's launcher starts with `#!/usr/bin/env node`, so the first `node`
//! on the ambient PATH runs it. `@pnpm/npm-conf` 3.0.3 then reads
//! (index.js, lib/defaults.js, https://github.com/pnpm/npm-conf/tree/v3.0.3):
//!
//! - a builtin file, `npmrc` in the folder above the folder of the module
//!   `require.resolve('npm', {paths: [<prefix>/lib/node]})` finds, ranked
//!   just below the command line;
//! - the global file, `<prefix>/etc/npmrc`, ranked below the user's;
//!
//! where `<prefix>` is the folder above the folder of Node's executable.
//!
//! The executable is named by where the search finds `node` and the link
//! there leads: `<prefix>/bin/node`. A version manager's shim that is not
//! itself a link to such a file, such as one in a `shims` folder, leaves
//! the prefix unknown. Only the npm that Node installs beside itself, in
//! `<prefix>/lib/node_modules/npm`, is followed; npm found anywhere else in
//! Node's module search leaves the builtin file unknown, and a search
//! observed to find no npm reads no builtin file.

use std::path::Path;

use effinterp_proto::{Fact, ObservationOutcome, PathKind};

use super::entry_absent;
use crate::builder::{PlanBuilder, WrittenSource};
use crate::models::InvocationCtx;
use crate::models::cache_query::observed_setting_file;

/// Node's installation prefix: the folder above the `bin` folder of the
/// `node` the ambient PATH selects, when every earlier entry is observed
/// not to hold one and the selected one leads to a file named `node`.
pub(super) fn node_installation_prefix(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
) -> Option<String> {
    for directory in crate::models::cache_query::ambient_cache_path(ctx)?.split(':') {
        // An empty entry names the working directory.
        let directory = if directory.is_empty() { "." } else { directory };
        let path = crate::paths::join_file(ctx.cwd, &format!("{directory}/node"))
            .filter(|path| path.starts_with('/'))?;
        if builder.created_alias_path(&path).is_some()
            || !matches!(
                builder.written_executable_source(&path, |resource, path| {
                    ctx.nest.source_mutation_may_alias(resource, path)
                }),
                WrittenSource::Host
            )
        {
            return None;
        }
        let ObservationOutcome::Path(fact) = builder.budget().observe_path(&path) else {
            return None;
        };
        // `execvp` passes over what is missing and what it may not run.
        if fact.kind == PathKind::Missing || fact.executable == Some(false) {
            continue;
        }
        if fact.executable != Some(true) {
            return None;
        }
        let executable = match (fact.kind, fact.followed) {
            (PathKind::File, _) => path,
            (PathKind::Symlink, Fact::Known(target))
                if target.kind.known() == Some(&PathKind::File) =>
            {
                target.path
            }
            _ => return None,
        };
        let bin = executable.strip_suffix("/node")?;
        let prefix = bin.strip_suffix("/bin")?;
        return (prefix.starts_with('/') && !prefix.is_empty()).then(|| prefix.to_owned());
    }
    None
}

/// Npm's builtin configuration file for Node's `prefix`: `Some(None)` when
/// Node's module search is observed to find no npm, `None` when what it
/// finds is unknown.
///
/// The search (`require.resolve` with `paths`) visits the `node_modules`
/// folder of `<prefix>/lib/node` and of each folder above it, then
/// `~/.node_modules`, `~/.node_libraries` and `<prefix>/lib/node` (with no
/// `NODE_PATH`), and in each takes `npm` as a file, with Node's file
/// suffixes, or as a package folder. Homebrew's Node keeps npm outside
/// its prefix, so that search finds nothing.
pub(super) fn npm_builtin_config_file(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    prefix: &str,
    home: &str,
) -> Option<Option<String>> {
    let start = format!("{prefix}/lib/node");
    let mut folders: Vec<String> = Path::new(&start)
        .ancestors()
        .filter(|folder| folder.file_name().is_none_or(|name| name != "node_modules"))
        .map(|folder| crate::paths::join_file(folder.to_str(), "node_modules"))
        .collect::<Option<_>>()?;
    folders.extend([
        format!("{home}/.node_modules"),
        format!("{home}/.node_libraries"),
        start,
    ]);
    let own_npm_folder = format!("{prefix}/lib/node_modules");
    for folder in folders {
        if entry_absent(builder, ctx, &folder)? {
            continue;
        }
        let mut found = false;
        for suffix in ["", ".js", ".json", ".node"] {
            found |= !entry_absent(builder, ctx, &format!("{folder}/npm{suffix}"))?;
        }
        if !found {
            continue;
        }
        // Only the npm Node installs beside itself, a package folder, is
        // followed.
        if folder != own_npm_folder {
            return None;
        }
        for suffix in [".js", ".json", ".node"] {
            if !entry_absent(builder, ctx, &format!("{folder}/npm{suffix}"))? {
                return None;
            }
        }
        return own_npm_builtin_file(builder, ctx, &folder).map(Some);
    }
    Some(None)
}

/// The builtin file for npm's package in `folder`: the resolved module sits
/// at the package root when `main` names a file there, so `npmrc` beside
/// the package folder is read.
fn own_npm_builtin_file(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    folder: &str,
) -> Option<String> {
    let manifest = observed_setting_file(builder, ctx, &format!("{folder}/npm/package.json"))??;
    let manifest = serde_json::from_str::<serde_json::Value>(&manifest).ok()?;
    if manifest.get("name")?.as_str()? != "npm" {
        return None;
    }
    let main = match manifest.get("main") {
        None => "index.js",
        Some(main) => main.as_str()?,
    };
    let main = main.strip_prefix("./").unwrap_or(main);
    (!main.is_empty()
        && !main.contains('/')
        && manifest.get("exports").is_none_or(|exports| {
            exports.get(".").is_some_and(|root| {
                let root = root
                    .as_array()
                    .and_then(|alternatives| alternatives.last())
                    .unwrap_or(root);
                root.as_str()
                    .is_some_and(|target| target.strip_prefix("./") == Some(main))
            })
        }))
    .then(|| format!("{folder}/npmrc"))
}
