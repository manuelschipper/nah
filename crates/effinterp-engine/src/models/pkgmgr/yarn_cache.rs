//! What `yarn cache dir` prints: the folder of Yarn Classic's package cache.
//!
//! The query is a Yarn Classic command
//! (https://classic.yarnpkg.com/lang/en/docs/cli/cache/). Yarn 2 and later
//! have only `yarn cache clean`, and their command line framework writes the
//! unknown-command error to stdout, so under them the query prints no folder
//! (yarnpkg/berry `packages/plugin-essentials/sources/commands/cache/`,
//! arcanis/clipanion `sources/advanced/Cli.ts`).
//!
//! Classic prints `<cache root>/v6` (`config.cacheFolder`, CACHE_VERSION 6
//! since 1.19.1), the root taken from, highest first
//! (src/config.js, src/cli/index.js, src/rc.js, src/registries/*.js at
//! https://github.com/yarnpkg/yarn/tree/v1.22.22/src):
//!
//! 1. the command line's last `--cache-folder` (or `--cache-folder=`),
//!    resolved against the working directory;
//! 2. a `--cache.cache-folder`, then a `--cache-folder`, the launcher's rc
//!    files supply as arguments ahead of the command line's, resolved
//!    against the rc file's folder;
//! 3. a `yarn_cache_folder` variable of the environment, its name in any
//!    case, a leading `~/` resolved below the home folder and anything else
//!    against the working directory;
//! 4. `cache-folder` in the registry's `.yarnrc` search: the project's
//!    (the nearest folder above the working directory with a
//!    `package.json`), then the user's (`$yarn_userconfig` or
//!    `~/.yarnrc`), the first file with the key deciding;
//! 5. the npm registry's settings, then the platform default.
//!
//! The rc files the launcher reads come first in every case: any of them may
//! hand off to another release through `yarn-path` (`yarnPath` in a
//! `.yarnrc.yml`), or add arguments that change what the query prints.
//! Releases 1.22.21 and 1.22.22 also exit before printing when the nearest
//! `package.json` that pins a package manager pins one other than Yarn 0 or
//! 1, unless `COREPACK_ROOT` or `SKIP_YARN_COREPACK_CHECK` is set.
//!
//! The folder is stated only for the releases whose source these rules were
//! read from: 1.22.4 through 1.22.19, and 1.22.21 and 1.22.22, identified by
//! the certified launcher being a package's `bin/yarn.js` whose manifest
//! names Yarn and the release (Yarn's launcher is the same since 1.10, so its
//! bytes alone name no release). The launcher must be one the engine did not
//! read as source, so that this model runs it: a launcher read as source runs
//! as its bytes, and the call's earlier Yarn commands then state none of the
//! settings they write. A Corepack shim, which picks the release from the
//! project's `packageManager` and Corepack's own defaults, is not Yarn's
//! launcher, so a pin alone establishes nothing.
//!
//! Yarn's own settings commands state their writes
//! (`record_yarn_settings_writes`), so a query after `yarn config set
//! cache-folder` or `yarn policies set-version` in the same call goes
//! unstated rather than reading the files as the host had them.
//!
//! Unsupported, so the folder stays unstated:
//! - the npm registry level and the default folder. The default is the first
//!   of the platform cache folder, `$TMPDIR/.yarn-cache-<uid>` and
//!   `$TMPDIR/.yarn-cache` Yarn can create and write, and the host does not
//!   report writability; the npm level includes `<node prefix>/etc/npmrc`.
//! - registry `.yarnrc` files past the user's, which begin with
//!   `<node prefix>/etc/yarnrc`: the prefix is that of the `node` binary
//!   that runs Yarn, which no observation names.
//! - the root account, whose home Yarn reads as `/usr/local/share` and
//!   Homebrew's build rewrites.
//! - Homebrew's `yarn`, a wrapper script that runs `libexec/bin/yarn.js`, and
//!   the tarball's `bin/yarn` shell launcher.
//!
//! The query's other failures, such as a configuration file below these in
//! precedence that Yarn cannot parse, print nothing; like every cache query
//! owner, this one describes the output of a query that succeeds.

mod yarnrc;

use std::collections::BTreeMap;

use effinterp_proto::{OsDialect, ProvenanceRef, ResourceExpr};

use self::yarnrc::{YarnrcValue, parse_yarnrc, resolve_rc_value};
use crate::builder::PlanBuilder;
use crate::models::cache_query::{
    CacheQueryInstallation, ObservedSettingFile, observed_followed_setting_file,
    observed_in_work_location,
};
use crate::models::{InvocationCtx, common::known_environment_value};
use crate::program_roles::folder_printer::prints_cache;

/// The cache layout folder of the supported releases (`CACHE_VERSION`).
const CLASSIC_CACHE_LAYOUT: &str = "v6";

/// The environment the folder depends on, read together so that one
/// planning asks the host for every unknown one.
const SETTING_NAMES: [&str; 11] = [
    "HOME",
    "XDG_CONFIG_HOME",
    "YARN_CONFIG",
    "YARN_CACHE_FOLDER",
    "yarn_cache_folder",
    "YARN_USERCONFIG",
    "yarn_userconfig",
    "FORCE_COLOR",
    "NODE_OPTIONS",
    "COREPACK_ROOT",
    "SKIP_YARN_COREPACK_CHECK",
];

/// The command line's own cache folder: `Some(None)` for a value that is
/// not literal text or starts with `-`.
struct YarnCacheQuery {
    cache_folder: Option<Option<String>>,
}

fn parse_cache_query(ctx: &InvocationCtx) -> Option<YarnCacheQuery> {
    let mut operands = Vec::new();
    let mut cache_folder = None;
    let mut words = ctx.argv[1..].iter();
    while let Some(word) = words.next() {
        let text = word.as_literal()?;
        // A value that looks like an option may be read as one before the
        // command runs: `--help` and `-h` print help, and `--color` makes
        // the output coloured (src/cli/index.js, supports-color `hasFlag`).
        let literal_folder = |value: &str| (!value.starts_with('-')).then(|| value.to_owned());
        if text == "--cache-folder" {
            cache_folder = Some(words.next()?.as_literal().and_then(literal_folder));
        } else if let Some(value) = text.strip_prefix("--cache-folder=") {
            cache_folder = Some(literal_folder(value));
        } else if text.starts_with('-') {
            return None;
        } else {
            operands.push(text);
        }
    }
    prints_cache("yarn", &operands).then_some(YarnCacheQuery { cache_folder })
}

/// Match the registered operands, with any `--cache-folder` options.
pub(in crate::models) fn is_cache_query(ctx: &InvocationCtx, _program: &str) -> bool {
    parse_cache_query(ctx).is_some()
}

/// Ask for environment settings, without asserting that the query runs Yarn.
pub(in crate::models) fn request_settings(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
) {
    for name in SETTING_NAMES {
        known_environment_value(builder, ctx, node, name);
    }
}

/// State the settings files Yarn's own commands write, so a later read of
/// them in the same call is no longer the host's. In Classic, `config set`
/// and `config delete` rewrite the user's `~/.yarnrc`
/// (src/cli/commands/config.js, `saveHomeConfig`); in Yarn 2 and later
/// `config set|unset` write a `.yarnrc.yml` in the project, or the home with
/// `-H`. `policies set-version`, and `set version` which Classic reads as it,
/// write a release and an rc file naming it into the project's lockfile
/// folder (src/cli/commands/policies.js), a workspace root this model does
/// not find. The folders it cannot name are an unresolved write.
pub(in crate::models) fn record_yarn_settings_writes(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    sub_index: usize,
) {
    use crate::models::common::arg_effect;
    use crate::word::Word;
    let dashed = |word: &Word| word.as_literal().is_some_and(|text| text.starts_with('-'));
    // The command is the first operand, or the next one when the first may
    // be the value of an option before it (`yarn --cwd x config set`).
    let words = &ctx.argv[1..];
    let operands: Vec<usize> = (0..words.len()).filter(|&at| !dashed(&words[at])).collect();
    let may_be_value = |at: usize| {
        at > 0
            && words[at - 1]
                .as_literal()
                .is_some_and(|text| text.starts_with('-') && !text.contains('='))
    };
    let mut commands =
        operands
            .iter()
            .take(if operands.first().is_some_and(|&at| may_be_value(at)) {
                2
            } else {
                1
            });
    let found = commands.find_map(|&at| {
        let action = operands
            .iter()
            .find(|&&next| next > at)
            .map(|&next| words[next].as_literal());
        match (words[at].as_literal(), action) {
            (Some("config"), None | Some(Some("get" | "list" | "current"))) => None,
            (Some("config"), _) => Some(Some(true)),
            (Some("policies"), Some(Some("set-version")))
            | (Some("set"), Some(Some("version"))) => Some(Some(false)),
            // A command spelled by a variable may be any of them.
            (None, _) => Some(None),
            _ => None,
        }
    });
    let Some(config) = found else {
        return;
    };
    let config = config.unwrap_or(true);
    let index = u32::try_from(sub_index).unwrap_or(u32::MAX);
    if config {
        for file in [".yarnrc", ".yarnrc.yml"] {
            let resource = match ctx.environment_value("HOME") {
                Some(ResourceExpr::Literal { value }) if value.starts_with('/') => {
                    crate::value::fs_path_resource(&format!(
                        "{}/{file}",
                        value.trim_end_matches('/')
                    ))
                }
                home => ResourceExpr::Join {
                    parts: vec![
                        home.unwrap_or(ResourceExpr::Parameter {
                            name: "HOME".to_owned(),
                        }),
                        ResourceExpr::Literal {
                            value: format!("/{file}"),
                        },
                    ],
                },
            };
            arg_effect(
                builder,
                ctx,
                model_node,
                index,
                "filesystem.write",
                resource,
                Default::default(),
            );
        }
    }
    arg_effect(
        builder,
        ctx,
        model_node,
        index,
        "filesystem.write",
        crate::value::unresolved_resource("filesystem"),
        Default::default(),
    );
}

/// Which `packageManager` check a supported release makes before it runs.
enum PackageManagerCheck {
    None,
    NearestPin,
}

/// The folder `yarn cache dir` prints, when the certified launcher is a
/// supported Classic release and every setting above the deciding one is
/// established.
pub(in crate::models) fn printed_cache(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    installation: &CacheQueryInstallation<'_>,
) -> Option<String> {
    let query = parse_cache_query(ctx)?;
    if !matches!(ctx.os_dialect(builder), OsDialect::Linux | OsDialect::Macos) {
        return None;
    }
    let model = installation.certificate;
    let settings = SETTING_NAMES
        .map(|name| (name, known_environment_value(builder, ctx, model, name)))
        .into_iter()
        .collect::<BTreeMap<_, _>>();
    let setting = |name: &str| settings[name].clone();
    let cwd = ctx.cwd.filter(|cwd| cwd.starts_with('/'))?;
    let check = classic_release(builder, ctx, installation)?;
    if !invoked_by_unprivileged_account(builder, ctx) {
        return None;
    }
    // Node's home folder is `$HOME`, which Yarn's rc search also reads.
    let home = setting("HOME")??;
    if !home.starts_with('/') {
        return None;
    }
    // Colour, which `FORCE_COLOR` turns on for a pipe, wraps the line in
    // terminal escapes; `NODE_OPTIONS` can load code before Yarn runs.
    if setting("FORCE_COLOR")?.is_some_and(|value| javascript_parse_int(&value) != Some(0))
        || setting("NODE_OPTIONS")?.is_some_and(|value| !value.is_empty())
    {
        return None;
    }
    if let PackageManagerCheck::NearestPin = check
        && setting("COREPACK_ROOT")?.is_none_or(|value| value.is_empty())
        && setting("SKIP_YARN_COREPACK_CHECK")?.is_none_or(|value| value.is_empty())
        && !nearest_pin_allows_classic(builder, ctx, cwd)?
    {
        return None;
    }
    let launcher_folder = launcher_cache_folder(
        builder,
        ctx,
        cwd,
        &home,
        setting("XDG_CONFIG_HOME")?,
        setting("YARN_CONFIG")?,
    )?;
    let root = match query.cache_folder {
        // Yarn treats an empty option as unset; a later setting then applies.
        Some(Some(folder)) if !folder.is_empty() => crate::paths::join_file(Some(cwd), &folder)?,
        Some(_) => return None,
        None => match launcher_folder {
            Some(folder) => folder,
            None => match environment_setting(builder, ctx, model, "yarn_cache_folder")? {
                Some(value) => resolve_with_home(&setting_text(value)?, &home, cwd)?,
                None => registry_cache_folder(builder, ctx, model, cwd, &home)?,
            },
        },
    };
    crate::paths::join_file(Some(&root), CLASSIC_CACHE_LAYOUT)
}

/// The supported release the certified launcher belongs to: an unread
/// `bin/yarn.js` outside the project and temporary folders, in a package
/// whose manifest names Yarn and a release these rules were read from.
fn classic_release(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    installation: &CacheQueryInstallation<'_>,
) -> Option<PackageManagerCheck> {
    // A launcher read as source runs as that source: neither this model
    // nor the writes of the call's earlier Yarn commands describe it. One
    // outside the project is not read, so the basename model runs it, and
    // the certified file and its package's manifest identify it.
    if installation.source_selected || observed_in_work_location(builder, ctx, installation) {
        return None;
    }
    let package = installation.path.strip_suffix("/bin/yarn.js")?;
    let ObservedSettingFile::Text(manifest) =
        observed_followed_setting_file(builder, ctx, &format!("{package}/package.json"))?
    else {
        return None;
    };
    let manifest = serde_json::from_str::<serde_json::Value>(&manifest).ok()?;
    if manifest.get("name")?.as_str()? != "yarn" {
        return None;
    }
    let patch = manifest.get("version")?.as_str()?.strip_prefix("1.22.")?;
    if patch.starts_with('0') || !patch.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    match patch.parse::<u32>().ok()? {
        4..=19 => Some(PackageManagerCheck::None),
        21 | 22 => Some(PackageManagerCheck::NearestPin),
        _ => None,
    }
}

/// The query runs as the invoking account, and the host names it as one
/// other than root.
fn invoked_by_unprivileged_account(builder: &PlanBuilder, ctx: &InvocationCtx) -> bool {
    builder.preserves_invoking_identity(Some(builder.current_execution()))
        && ctx
            .nest
            .context
            .filter(|_| builder.is_host_realm())
            .and_then(|host| host.process_identity.as_ref())
            .is_some_and(|identity| identity.uid != 0)
}

/// Node's `parseInt(value, 10)` for the leading integer of a string.
fn javascript_parse_int(value: &str) -> Option<i64> {
    let value = value.trim_start();
    let (sign, digits) = match value.strip_prefix('-') {
        Some(rest) => (-1, rest),
        None => (1, value.strip_prefix('+').unwrap_or(value)),
    };
    let end = digits
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(digits.len());
    digits[..end]
        .parse::<i64>()
        .ok()
        .map(|number| sign * number)
}

/// Whether the nearest `package.json` above `cwd` that pins a package
/// manager pins Yarn 0 or 1, as releases from 1.22.21 require
/// (`findPackageManager` in src/cli/index.js). A manifest Node cannot parse
/// is passed over there; here it is unknown.
fn nearest_pin_allows_classic(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    cwd: &str,
) -> Option<bool> {
    for folder in folders_up_to_root(cwd) {
        let file = crate::paths::join_file(Some(&folder), "package.json")?;
        match observed_followed_setting_file(builder, ctx, &file)? {
            ObservedSettingFile::Absent | ObservedSettingFile::Directory => {}
            ObservedSettingFile::Text(text) => {
                let manifest = serde_json::from_str::<serde_json::Value>(&text).ok()?;
                if let Some(pin) = manifest.get("packageManager").and_then(|pin| pin.as_str()) {
                    return Some(pin.starts_with("yarn@0.") || pin.starts_with("yarn@1."));
                }
            }
        }
    }
    Some(true)
}

/// `folder` and each folder above it, nearest first.
fn folders_up_to_root(folder: &str) -> Vec<String> {
    let mut folders = vec![folder.to_owned()];
    while let Some((parent, _)) = folders.last().unwrap().rsplit_once('/') {
        let parent = if parent.is_empty() { "/" } else { parent };
        if folders.last().is_some_and(|last| last == parent) {
            break;
        }
        folders.push(parent.to_owned());
    }
    folders
}

/// The cache folder the launcher's rc files pass as an argument, when every
/// file is known, none hands off to another release and none adds another
/// argument to the query. `Some(None)` when they pass none.
fn launcher_cache_folder(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    cwd: &str,
    home: &str,
    xdg_config_home: Option<String>,
    yarn_config: Option<String>,
) -> Option<Option<String>> {
    // `getRcPaths` in src/util/rc.js: each folder from the root down to the
    // working directory, then the system and home files, then `$YARN_CONFIG`.
    let mut paths = Vec::new();
    for folder in folders_up_to_root(cwd).into_iter().rev() {
        for name in [".yarnrc", ".yarnrc.yml"] {
            paths.push(crate::paths::join_file(Some(&folder), name)?);
        }
    }
    let config_directory = match xdg_config_home.filter(|value| !value.is_empty()) {
        Some(folder) => crate::paths::join_file(Some(cwd), &format!("{folder}/yarn"))?,
        None => format!("{home}/.config/yarn"),
    };
    paths.extend([
        "/etc/yarn/config".to_owned(),
        "/etc/yarnrc".to_owned(),
        config_directory,
        format!("{home}/.config/yarn/config"),
        format!("{home}/.config/yarn"),
        format!("{home}/.yarn/config"),
        format!("{home}/.yarnrc"),
        format!("{home}/.yarnrc.yml"),
    ]);
    if let Some(file) = yarn_config.filter(|value| !value.is_empty()) {
        // Only a value that is exactly `.yarnrc` gains a `.yml` sibling.
        let sibling = (file == ".yarnrc").then(|| format!("{cwd}/.yarnrc.yml"));
        paths.push(crate::paths::join_file(Some(cwd), &file)?);
        paths.extend(sibling);
    }
    // Later files replace earlier keys, as `Object.assign` merges them.
    let mut merged: Vec<(String, YarnrcValue)> = Vec::new();
    for path in paths {
        let text = match observed_followed_setting_file(builder, ctx, &path)? {
            ObservedSettingFile::Absent | ObservedSettingFile::Directory => continue,
            ObservedSettingFile::Text(_) if path.ends_with(".yml") => return None,
            ObservedSettingFile::Text(text) => text,
        };
        for (key, value) in parse_yarnrc(&text)? {
            let value = resolve_rc_value(&path, &key, value)?;
            match merged.iter_mut().find(|(known, _)| *known == key) {
                Some((_, known)) => *known = value,
                None => merged.push((key, value)),
            }
        }
    }
    let mut folders = [None, None];
    for (key, value) in merged {
        if key == "yarn-path" || key == "yarnPath" {
            return None;
        }
        // `--<command>.<option>` applies to one command, `--<option>` to all.
        let Some(argument) = key.strip_prefix("--") else {
            continue;
        };
        let (command, option) = match argument.find('.') {
            Some(index) if index > 0 => (&argument[..index], &argument[index + 1..]),
            _ => ("*", argument),
        };
        let slot = match command {
            "*" => 0,
            "cache" => 1,
            _ => continue,
        };
        if option != "cache-folder" {
            return None;
        }
        folders[slot] = Some(setting_text(value)?);
    }
    // Command-specific arguments follow the general ones, and the last wins.
    let [general, cache] = folders;
    Some(cache.or(general))
}

/// A value that names a folder, rather than a flag or number Yarn would
/// turn into a relative folder or fail on.
fn setting_text(value: YarnrcValue) -> Option<String> {
    match value {
        YarnrcValue::Text(text) if !text.is_empty() => Some(text),
        _ => None,
    }
}

/// A `yarn_<key>` variable as Yarn's registry reads it (`mergeEnv` in
/// src/registries/base-registry.js): every variable whose name maps to the
/// key, its text `true` or `false` read as a flag. Both usual spellings are
/// asked for when unknown, and every visible spelling must agree.
/// `Some(None)` when none is set.
fn environment_setting(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model: ProvenanceRef,
    name: &str,
) -> Option<Option<YarnrcValue>> {
    let lower = known_environment_value(builder, ctx, model, name);
    let upper = known_environment_value(builder, ctx, model, &name.to_ascii_uppercase());
    let mut values = vec![lower?, upper?];
    let key = yarn_environment_key(name);
    for visible in ctx.nest.environment_names() {
        if yarn_environment_key(&visible) == key {
            match ctx.environment_value(&visible) {
                Some(ResourceExpr::Literal { value }) => values.push(Some(value)),
                _ => return None,
            }
        }
    }
    let mut set = values.into_iter().flatten();
    let Some(value) = set.next() else {
        return Some(None);
    };
    if !set.all(|other| other == value) {
        return None;
    }
    Some(Some(match value.as_str() {
        "true" | "false" => YarnrcValue::Flag(value == "true"),
        _ => YarnrcValue::Text(value),
    }))
}

/// The registry key a variable sets: its lowercased name without `yarn_`,
/// `__` read as `.` and every other `_` after a character as `-`.
fn yarn_environment_key(name: &str) -> Option<String> {
    let name = name.to_ascii_lowercase();
    let name = name.strip_prefix("yarn_")?.replace("__", ".");
    let mut key = String::with_capacity(name.len());
    let mut previous = None;
    for character in name.chars() {
        key.push(
            if character == '_' && previous.is_some_and(|previous| previous != '_') {
                '-'
            } else {
                character
            },
        );
        previous = Some(character);
    }
    Some(key)
}

/// `resolveWithHome` in src/util/path.js.
fn resolve_with_home(value: &str, home: &str, cwd: &str) -> Option<String> {
    match value.strip_prefix("~/") {
        Some(rest) => crate::paths::join_file(Some(home), rest),
        None => crate::paths::join_file(Some(cwd), value),
    }
}

/// `cache-folder` from the project's or the user's `.yarnrc`, the first of
/// the two that has the key; past them the registry search is unknown.
fn registry_cache_folder(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model: ProvenanceRef,
    cwd: &str,
    home: &str,
) -> Option<String> {
    let project = project_root(builder, ctx, cwd)?;
    let user = match environment_setting(builder, ctx, model, "yarn_userconfig")? {
        None => format!("{home}/.yarnrc"),
        Some(YarnrcValue::Text(file)) if file.is_empty() => format!("{home}/.yarnrc"),
        Some(value) => crate::paths::join_file(Some(cwd), &setting_text(value)?)?,
    };
    for file in [crate::paths::join_file(Some(&project), ".yarnrc")?, user] {
        // The registry reads what exists, so a folder here fails the read.
        let text = match observed_followed_setting_file(builder, ctx, &file)? {
            ObservedSettingFile::Absent => continue,
            ObservedSettingFile::Directory => return None,
            ObservedSettingFile::Text(text) => text,
        };
        if let Some((key, value)) = parse_yarnrc(&text)?
            .into_iter()
            .find(|(key, _)| key == "cache-folder")
        {
            // The registry resolves only a nonempty text; an empty or
            // false value still decides, and leaves the default folder.
            let folder = setting_text(value)?;
            return setting_text(resolve_rc_value(&file, &key, YarnrcValue::Text(folder))?);
        }
    }
    None
}

/// `findProjectRoot` in src/cli/index.js: the nearest folder from `cwd` up
/// that holds a `package.json`, else `cwd`.
fn project_root(builder: &PlanBuilder, ctx: &InvocationCtx, cwd: &str) -> Option<String> {
    for folder in folders_up_to_root(cwd) {
        let manifest = crate::paths::join_file(Some(&folder), "package.json")?;
        if !matches!(
            observed_followed_setting_file(builder, ctx, &manifest)?,
            ObservedSettingFile::Absent
        ) {
            return Some(folder);
        }
    }
    Some(cwd.to_owned())
}
