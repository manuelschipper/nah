//! What `pnpm store path` prints: the folder of pnpm's content-addressable
//! store (https://pnpm.io/cli/store#path).
//!
//! The rules are read from pnpm 10.34.6 through 10.34.9, whose config,
//! command line and store sources are the same
//! (https://github.com/pnpm/pnpm/tree/v10.34.9: config/config/src/index.ts,
//! cli/cli-utils/src/getConfig.ts, pnpm/src/main.ts,
//! store/plugin-commands-store/src/store.ts, store/store-path/src/index.ts;
//! settings at https://pnpm.io/10.x/settings and https://pnpm.io/10.x/npmrc).
//! The query prints `getStorePath` of the `storeDir` setting, which comes
//! from, highest first:
//!
//! 1. the command line's last `--store-dir` (or its old name `--store`);
//! 2. `storeDir` in the workspace's `pnpm-workspace.yaml`;
//! 3. `store-dir` in the npm-style layers `@pnpm/npm-conf` 3.0.3 merges:
//!    npm's builtin file in Node's installation, the `npm_config_*`
//!    environment, the project's `.npmrc` (in the folder npm's prefix
//!    search finds), the workspace's `.npmrc`, the user's `~/.npmrc`, npm's
//!    global file in Node's installation (`node_installation`), pnpm's own
//!    `rc` in its configuration folder, and the `dist/pnpmrc` of the
//!    installed package.
//!
//! A leading `~/` reads `$HOME`. The printed folder is the setting with
//! the store layout `v10` joined to it, unless it already ends in `/v10`.
//! The project's `.pnpmfile.cjs` (under any name Node's `require` tries for
//! it), a `pnpmfile` or `global-pnpmfile` setting, and the workspace's
//! `configDependencies` run code that may rewrite the setting
//! (`updateConfig`), so each must be absent; so must settings that move
//! them or print to stdout first (`lockfile-dir`,
//! `shared-workspace-lockfile`, `use-node-version`, `force`,
//! `allowNonAppliedPatches`, and the workspace keys pnpm copies over its
//! folders and release, such as `workspaceDir`). A `packageManager` pin
//! naming another pnpm release makes pnpm run that release instead.
//!
//! The release is named by the certified launcher being a package's
//! `bin/pnpm.cjs` whose manifest names pnpm and the release, never by the
//! folder it is installed in; the launcher must be one this engine does
//! not read as source, so that this model runs it. A Corepack shim, which
//! picks the release from the project's pin, and pnpm's standalone
//! executable are not this launcher.
//!
//! Yarn's settings writes have a pnpm twin: `pnpm config set|delete`,
//! `pnpm set` and `pnpm self-update` state an unresolved write
//! (`record_pnpm_settings_writes`), so a later query in the same call goes
//! unstated.
//!
//! Unsupported, so the folder stays unstated:
//! - other releases: pnpm 9 and earlier use the layout `v3` and other config
//!   sources, pnpm 11 reads its settings from `config.yaml` and the
//!   `pnpm_config_*` environment and uses `v11`, and pnpm 12 is a native
//!   executable with its own resolver.
//! - the default store and a relative setting. Unset, the store is in the
//!   pnpm home folder only when a file in the project can be hard linked
//!   there, which the host does not report; a relative one is resolved
//!   against the real path of the workspace or project folder.
//! - a value in quotes or with `${...}`, a configuration file with a
//!   `[section]`, and a workspace manifest whose YAML is not plain.
//!
//! The query's other failures, such as an invalid workspace manifest, print
//! nothing; like every cache query owner, this one describes the output of
//! a query that succeeds.

mod node_installation;
mod npmrc;
mod workspace_manifest;

use std::path::Path;

use effinterp_proto::{ObservationOutcome, OsDialect, PathKind, ProvenanceRef, ResourceExpr};

use self::node_installation::{node_installation_prefix, npm_builtin_config_file};
use self::npmrc::{NpmrcValue, npm_environment_key, npm_field, parse_npmrc};
use self::workspace_manifest::{WorkspaceSetting, parse_workspace_manifest};
use crate::builder::{PlanBuilder, WrittenSource};
use crate::models::cache_query::{
    CacheQueryInstallation, observed_in_work_location, observed_setting_file,
};
use crate::models::{InvocationCtx, common::known_environment_value};
use crate::program_roles::folder_printer::prints_cache;
use crate::word::Word;

/// The store layout folder of the supported releases (`STORE_VERSION`).
const STORE_LAYOUT: &str = "v10";

/// npm-style settings that run code which may rewrite the store setting,
/// move where pnpm looks for that code, or print to stdout before the
/// folder. Each must be absent from every layer.
const BEHAVIOR_SETTINGS: [&str; 7] = [
    "pnpmfile",
    "global-pnpmfile",
    "ignore-pnpmfile",
    "use-node-version",
    "lockfile-dir",
    "shared-workspace-lockfile",
    "force",
];

/// npm-style settings that decide which files the later layers are. They
/// take effect from the builtin file, the environment and the project file.
const LAYER_LOCATION_SETTINGS: [&str; 5] = [
    "userconfig",
    "globalconfig",
    "prefix",
    "global",
    "workspace-prefix",
];

/// The workspace manifest's twins of `BEHAVIOR_SETTINGS`, with the config
/// dependencies it installs and a deprecated key it warns about on stdout.
/// pnpm copies every top-level key onto its config, so the keys that move
/// the folders it reads, or pick the release that runs, are here as well.
const WORKSPACE_BEHAVIOR_SETTINGS: [&str; 13] = [
    "workspaceDir",
    "dir",
    "wantedPackageManager",
    "managePackageManagerVersions",
    "pnpmfile",
    "globalPnpmfile",
    "ignorePnpmfile",
    "useNodeVersion",
    "lockfileDir",
    "sharedWorkspaceLockfile",
    "force",
    "configDependencies",
    "allowNonAppliedPatches",
];

/// The environment besides `npm_config_*` the folder depends on.
const ENVIRONMENT_NAMES: [&str; 8] = [
    "HOME",
    "XDG_CONFIG_HOME",
    "NODE_OPTIONS",
    "NODE_PATH",
    "PREFIX",
    "DESTDIR",
    "NPM_CONFIG_WORKSPACE_DIR",
    "npm_config_workspace_dir",
];

/// The command line's own store setting: `Some(None)` for a value that is
/// not literal text or starts with `-`, which pnpm may read as an option.
struct StorePathQuery {
    store_dir: Option<Option<String>>,
}

fn parse_store_path_query(ctx: &InvocationCtx) -> Option<StorePathQuery> {
    let mut operands = Vec::new();
    let mut store_dir = None;
    let mut words = ctx.argv[1..].iter();
    let literal_folder = |value: &str| (!value.starts_with('-')).then(|| value.to_owned());
    while let Some(word) = words.next() {
        let text = word.as_literal()?;
        if matches!(text, "--store-dir" | "--store") {
            store_dir = Some(words.next()?.as_literal().and_then(literal_folder));
        } else if let Some(value) = text
            .strip_prefix("--store-dir=")
            .or_else(|| text.strip_prefix("--store="))
        {
            store_dir = Some(literal_folder(value));
        } else if text.starts_with('-') {
            return None;
        } else {
            operands.push(text);
        }
    }
    prints_cache("pnpm", &operands).then_some(StorePathQuery { store_dir })
}

/// Match the registered operands, with any `--store-dir` options.
pub(in crate::models) fn is_cache_query(ctx: &InvocationCtx, _program: &str) -> bool {
    parse_store_path_query(ctx).is_some()
}

/// Ask for environment settings, without asserting that the query runs pnpm.
pub(in crate::models) fn request_settings(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
) {
    PnpmEnvironment::read(builder, ctx, node);
}

/// State the settings `pnpm config set|delete` and `pnpm set` write: pnpm's
/// own `rc`, or with `--location project` the project's `.npmrc`; and what
/// `pnpm self-update` writes: the project's `packageManager` pin when it
/// pins pnpm, else another release in the pnpm home
/// (tools/plugin-commands-self-updater/src/selfUpdate.ts). Which files is
/// not resolved here, so the write is unresolved.
pub(in crate::models) fn record_pnpm_settings_writes(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    sub: &str,
    sub_index: usize,
) {
    let action = || {
        ctx.argv
            .get(sub_index + 1..)
            .unwrap_or_default()
            .iter()
            .find(|word| !word.as_literal().is_some_and(|text| text.starts_with('-')))
            .map(Word::as_literal)
    };
    let writes = match sub {
        "set" | "self-update" => true,
        "config" | "c" => !matches!(action(), None | Some(Some("get" | "list"))),
        _ => false,
    };
    if writes {
        crate::models::common::arg_effect(
            builder,
            ctx,
            model_node,
            u32::try_from(sub_index).unwrap_or(u32::MAX),
            "filesystem.write",
            crate::value::unresolved_resource("filesystem"),
            Default::default(),
        );
    }
}

/// The folder `pnpm store path` prints, when the certified launcher is a
/// supported release and every setting source that can change the answer
/// is established.
pub(in crate::models) fn printed_cache(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    installation: &CacheQueryInstallation<'_>,
) -> Option<String> {
    let query = parse_store_path_query(ctx)?;
    let os = ctx.os_dialect(builder);
    if !matches!(os, OsDialect::Linux | OsDialect::Macos) {
        return None;
    }
    let environment = PnpmEnvironment::read(builder, ctx, installation.certificate)?;
    let cwd = ctx.cwd.filter(|cwd| cwd.starts_with('/'))?;
    let release = installed_release(builder, ctx, installation)?;
    let home = environment.home.as_str();
    // `NODE_OPTIONS` can load code before pnpm runs, and `NODE_PATH` adds
    // folders to Node's search for npm's builtin file.
    if environment.node_options.is_some() || environment.node_path.is_some() {
        return None;
    }
    let node_prefix = node_installation_prefix(builder, ctx)?;
    let workspace = match environment.workspace_dir.as_deref() {
        // The variable names the folder whether or not a manifest is there.
        Some(folder) => Some(crate::paths::join_file(None, folder)?),
        None => found_workspace(builder, ctx, cwd)?,
    };
    let project = npm_local_prefix(builder, ctx, cwd)?;
    let config_folder = match environment.xdg_config_home.as_deref() {
        Some(folder) => crate::paths::join_file(None, &format!("{folder}/pnpm"))?,
        None if os == OsDialect::Macos => format!("{home}/Library/Preferences/pnpm"),
        None => format!("{home}/.config/pnpm"),
    };
    // The layers, highest first, and whether they may move later ones.
    let mut layers: Vec<(Vec<(String, NpmrcValue)>, bool)> = Vec::new();
    if let Some(file) = npm_builtin_config_file(builder, ctx, &node_prefix, home)? {
        layers.push((npmrc_layer(builder, ctx, &file)?, true));
    }
    layers.push((environment.npm_settings, true));
    // npm-conf reads no project file where it would be the user's.
    let user_file = format!("{home}/.npmrc");
    let project_file = format!("{project}/.npmrc");
    if project_file != user_file {
        layers.push((npmrc_layer(builder, ctx, &project_file)?, true));
    }
    if let Some(workspace) = &workspace {
        layers.push((
            npmrc_layer(builder, ctx, &format!("{workspace}/.npmrc"))?,
            false,
        ));
    }
    for file in [
        user_file,
        format!("{node_prefix}/etc/npmrc"),
        format!("{config_folder}/rc"),
        format!("{}/dist/pnpmrc", release.package),
    ] {
        layers.push((npmrc_layer(builder, ctx, &file)?, false));
    }
    for (settings, moves_layers) in &layers {
        if settings.iter().any(|(key, _)| {
            BEHAVIOR_SETTINGS.contains(&key.as_str())
                || *moves_layers && LAYER_LOCATION_SETTINGS.contains(&key.as_str())
        }) {
            return None;
        }
    }
    let workspace_settings = match &workspace {
        Some(folder) => {
            match observed_setting_file(builder, ctx, &format!("{folder}/pnpm-workspace.yaml"))? {
                Some(text) => parse_workspace_manifest(&text)?,
                None => Vec::new(),
            }
        }
        None => Vec::new(),
    };
    if workspace_settings
        .iter()
        .any(|(key, _)| WORKSPACE_BEHAVIOR_SETTINGS.contains(&key.as_str()))
    {
        return None;
    }
    // The root manifest and the default pnpmfile are in the workspace
    // folder, or without one the project folder.
    let root = workspace.as_deref().unwrap_or(&project);
    if !root_manifest_keeps_release(builder, ctx, root, &release.version)? {
        return None;
    }
    // Node's `require` of the default pnpmfile also loads it under the
    // names its file lookup tries, or as a folder.
    for suffix in ["", ".js", ".json", ".node"] {
        if !entry_absent(builder, ctx, &format!("{root}/.pnpmfile.cjs{suffix}"))? {
            return None;
        }
    }
    let store_dir = match query.store_dir {
        Some(store_dir) => store_dir?,
        None => match workspace_settings
            .into_iter()
            .find(|(key, _)| key == "storeDir")
        {
            Some((_, WorkspaceSetting::Text(text))) => text,
            Some((_, WorkspaceSetting::Other)) => return None,
            None => match layers
                .into_iter()
                .find_map(|(settings, _)| settings.into_iter().find(|(key, _)| key == "store-dir"))
            {
                Some((_, NpmrcValue::Text(text))) => text,
                _ => return None,
            },
        },
    };
    printed_store_folder(&store_dir, home)
}

/// `transformPath` then `getStorePath` for a setting: `~/` read below the
/// home folder, an absolute folder kept, and the layout joined unless the
/// folder already ends in it. Node's `path.join` normalizes the folder.
fn printed_store_folder(store_dir: &str, home: &str) -> Option<String> {
    let folder = if let Some(rest) = store_dir.strip_prefix("~/") {
        // `path.join` keeps a trailing separator, so such a folder never
        // ends in the layout and gains it.
        if rest.ends_with('/') {
            return Some(crate::paths::normalize_path(&format!(
                "{home}/{rest}/{STORE_LAYOUT}"
            )));
        }
        crate::paths::normalize_path(&format!("{home}/{rest}"))
    } else if store_dir.starts_with('/') {
        store_dir.to_owned()
    } else {
        return None;
    };
    if folder.ends_with(&format!("/{STORE_LAYOUT}")) {
        Some(folder)
    } else {
        Some(crate::paths::normalize_path(&format!(
            "{folder}/{STORE_LAYOUT}"
        )))
    }
}

/// The supported release and its package folder.
struct PnpmRelease {
    package: String,
    version: String,
}

/// The release the certified launcher belongs to: an unread
/// `bin/pnpm.cjs` outside the project and temporary folders, in a package
/// whose manifest names pnpm and a release these rules were read from.
fn installed_release(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    installation: &CacheQueryInstallation<'_>,
) -> Option<PnpmRelease> {
    if installation.source_selected || observed_in_work_location(builder, ctx, installation) {
        return None;
    }
    let package = installation.path.strip_suffix("/bin/pnpm.cjs")?;
    let manifest = observed_setting_file(builder, ctx, &format!("{package}/package.json"))??;
    let manifest = serde_json::from_str::<serde_json::Value>(&manifest).ok()?;
    if manifest.get("name")?.as_str()? != "pnpm" {
        return None;
    }
    let version = manifest.get("version")?.as_str()?;
    let patch = version.strip_prefix("10.34.")?;
    (patch.len() == 1 && (6..=9).contains(&patch.parse::<u8>().ok()?)).then(|| PnpmRelease {
        package: package.to_owned(),
        version: version.to_owned(),
    })
}

/// Whether the root manifest leaves this release to run the query: no
/// `packageManager` pin naming another pnpm release (which pnpm switches to,
/// or warns about on stdout when the pin is not a version), and none of the
/// `pnpm` settings that install code or warn. `None` when the manifest is
/// unknown.
fn root_manifest_keeps_release(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    folder: &str,
    release: &str,
) -> Option<bool> {
    let Some(text) = observed_setting_file(builder, ctx, &format!("{folder}/package.json"))? else {
        // pnpm reads `package.json5` or `package.yaml` in its place.
        return Some(
            entry_absent(builder, ctx, &format!("{folder}/package.json5"))?
                && entry_absent(builder, ctx, &format!("{folder}/package.yaml"))?,
        );
    };
    let manifest = serde_json::from_str::<serde_json::Value>(&text).ok()?;
    if let Some(pin) = manifest.get("packageManager") {
        // `parsePackageManager` in config/config/src/index.ts.
        let pin = pin.as_str()?;
        if let Some((name, reference)) = pin.split_once('@') {
            let reference = reference.split('@').next().unwrap_or(reference);
            let version = reference.split('+').next().unwrap_or(reference);
            if name == "pnpm" && !reference.contains(':') && version != release {
                return Some(false);
            }
        }
    }
    let settings = manifest.get("pnpm");
    Some(
        !["configDependencies", "allowNonAppliedPatches"]
            .iter()
            .any(|key| settings.and_then(|settings| settings.get(key)).is_some()),
    )
}

/// The settings of one npm-style file: none when it is observed absent.
fn npmrc_layer(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    path: &str,
) -> Option<Vec<(String, NpmrcValue)>> {
    match observed_setting_file(builder, ctx, path)? {
        Some(text) => parse_npmrc(&text),
        None => Some(Vec::new()),
    }
}

/// The nearest folder from `cwd` up holding `pnpm-workspace.yaml`
/// (`findWorkspaceDir`), `Some(None)` when none does.
fn found_workspace(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    cwd: &str,
) -> Option<Option<String>> {
    for folder in Path::new(cwd).ancestors() {
        let folder = folder.to_str()?;
        let file = crate::paths::join_file(Some(folder), "pnpm-workspace.yaml")?;
        if observed_setting_file(builder, ctx, &file)?.is_some() {
            return Some(Some(folder.to_owned()));
        }
    }
    Some(None)
}

/// npm's prefix search (`findPrefix` in `@pnpm/npm-conf`'s lib/util.js):
/// the nearest folder from `cwd` up, short of the root, that holds any of
/// these entries, else `cwd`.
fn npm_local_prefix(builder: &PlanBuilder, ctx: &InvocationCtx, cwd: &str) -> Option<String> {
    // Below a `node_modules` folder the search starts above it instead.
    if Path::new(cwd).file_name()? == "node_modules" {
        return None;
    }
    for folder in Path::new(cwd).ancestors() {
        let folder = folder.to_str()?;
        if folder == "/" {
            break;
        }
        for name in [
            "node_modules",
            "package.json",
            "package.json5",
            "package.yaml",
            "pnpm-workspace.yaml",
        ] {
            if !entry_absent(builder, ctx, &format!("{folder}/{name}"))? {
                return Some(folder.to_owned());
            }
        }
    }
    Some(cwd.to_owned())
}

/// Whether the host shows nothing at `path`, with no earlier write that may
/// reach it; `None` when that is unknown.
fn entry_absent(builder: &PlanBuilder, ctx: &InvocationCtx, path: &str) -> Option<bool> {
    if let Some(file) = observed_setting_file(builder, ctx, path) {
        return Some(file.is_none());
    }
    if !matches!(
        builder.written_source(path, |resource, path| {
            ctx.nest.source_mutation_may_alias(resource, path)
        }),
        WrittenSource::Host
    ) {
        return None;
    }
    match builder.budget().observe_path(path) {
        ObservationOutcome::Path(fact) => Some(fact.kind == PathKind::Missing),
        _ => None,
    }
}

/// The environment the folder depends on, read together so that one
/// planning asks the host for every unknown variable.
struct PnpmEnvironment {
    /// Node's home folder, `os.homedir()`.
    home: String,
    /// A nonempty `NODE_OPTIONS`.
    node_options: Option<String>,
    /// A nonempty `NODE_PATH`.
    node_path: Option<String>,
    /// A nonempty `XDG_CONFIG_HOME`.
    xdg_config_home: Option<String>,
    /// The workspace folder `NPM_CONFIG_WORKSPACE_DIR` names.
    workspace_dir: Option<String>,
    /// The `npm_config_*` layer, for the settings that matter here.
    npm_settings: Vec<(String, NpmrcValue)>,
}

impl PnpmEnvironment {
    fn read(builder: &mut PlanBuilder, ctx: &InvocationCtx, model: ProvenanceRef) -> Option<Self> {
        let mut known = |name: &str| known_environment_value(builder, ctx, model, name);
        let named = ENVIRONMENT_NAMES.map(&mut known);
        let npm_keys = std::iter::once("store-dir")
            .chain(BEHAVIOR_SETTINGS)
            .chain(LAYER_LOCATION_SETTINGS);
        // Both usual spellings of each variable are asked for.
        let spelled: Vec<_> = npm_keys
            .map(|key| {
                let lower = format!("npm_config_{}", key.replace('-', "_"));
                let values = [known(&lower), known(&lower.to_ascii_uppercase())];
                (key, values)
            })
            .collect();
        let [
            home,
            xdg_config_home,
            node_options,
            node_path,
            prefix,
            destdir,
            workspace_upper,
            workspace_lower,
        ] = named;
        let nonempty = |value: Option<String>| value.filter(|value| !value.is_empty());
        let home = home??;
        if !home.starts_with('/') {
            return None;
        }
        // These move npm's global file away from Node's installation.
        if nonempty(prefix?).is_some() || nonempty(destdir?).is_some() {
            return None;
        }
        let xdg_config_home = nonempty(xdg_config_home?);
        if xdg_config_home
            .as_ref()
            .is_some_and(|folder| !folder.starts_with('/'))
        {
            return None;
        }
        // `process.env[NAME] ?? process.env[name]`: an empty upper-case
        // value still hides the lower-case one, and then names no folder.
        let workspace_dir = match workspace_upper? {
            Some(value) => nonempty(Some(value)),
            None => nonempty(workspace_lower?),
        };
        if workspace_dir
            .as_ref()
            .is_some_and(|folder| !folder.starts_with('/'))
        {
            return None;
        }
        let mut npm_settings = Vec::new();
        for (key, values) in spelled {
            let mut set = Vec::new();
            for value in values {
                set.extend(nonempty(value?));
            }
            // Every visible spelling must agree with the usual ones.
            for name in ctx.nest.environment_names() {
                if npm_environment_key(&name).as_deref() == Some(key) {
                    match ctx.environment_value(&name) {
                        Some(ResourceExpr::Literal { value }) => set.extend(nonempty(Some(value))),
                        _ => return None,
                    }
                }
            }
            let Some(value) = set.first() else {
                continue;
            };
            if set.iter().any(|other| other != value) {
                return None;
            }
            npm_settings.push((key.to_owned(), npm_field(value)));
        }
        Some(Self {
            home,
            node_options: nonempty(node_options?),
            node_path: nonempty(node_path?),
            xdg_config_home,
            workspace_dir,
            npm_settings,
        })
    }
}
