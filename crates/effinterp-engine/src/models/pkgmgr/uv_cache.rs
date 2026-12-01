//! What `uv cache dir` prints: the folder of uv's cache.
//!
//! The rules are uv 0.13.10's (docs.astral.sh/uv/concepts/cache and
//! concepts/configuration-files; `Cache::from_settings` in
//! `crates/uv-cache/src/cli.rs`, `run` in `crates/uv/src/lib.rs`,
//! `FilesystemOptions` in `crates/uv-settings/src/lib.rs`):
//!
//! - `--no-cache` (`-n`, `--no-cache-dir`), `UV_NO_CACHE` or a configured
//!   `no-cache = true` selects a fresh temporary folder no planning can name.
//! - Otherwise `--cache-dir` or `UV_CACHE_DIR`, else the configured
//!   `cache-dir`, printed as written: uv neither expands nor absolutizes it.
//! - Otherwise `$XDG_CACHE_HOME/uv` (an absolute value only) or
//!   `~/.cache/uv`, except that on macOS an existing `~/Library/Caches/uv`
//!   is kept.
//!
//! Configuration is `--config-file` or `UV_CONFIG_FILE` alone; none under
//! `--no-config`, `UV_NO_CONFIG` or `--isolated`; otherwise the project's,
//! over the user's `uv/uv.toml` (in `$XDG_CONFIG_HOME` or `~/.config`), over
//! the first system file (`uv/uv.toml` in each `$XDG_CONFIG_DIRS` folder,
//! else `/etc/uv/uv.toml`). The project file is the nearest `uv.toml`, or
//! `pyproject.toml` with `[tool.uv]`, searched upward from the workspace
//! root or the working directory. Workspace discovery can start that search
//! above the working directory, so a project setting is taken only from the
//! working directory's own file when no other folder on its path holds one.
//! `-q` silences stdout, and `--color always`, `FORCE_COLOR` or
//! `CLICOLOR_FORCE` colour it.
//!
//! A PATH certificate names a file, not a uv release, so the folder is
//! stated only where every release since `uv cache dir` (0.1.6) prints the
//! same one (`#[attr_added_in]` in `crates/uv-static/src/env_vars.rs` and
//! the changelog date each split):
//!
//! - Before 0.3.0 the macOS default was always `~/Library/Caches/uv`, so it
//!   is stated only where that folder exists.
//! - Before 0.4.4 uv printed the cache folder canonicalized, so the folder
//!   must show no link.
//! - Before 0.5.0 `FORCE_COLOR` beat `--color never`.
//! - Releases before `UV_CONFIG_FILE` (0.1.34) and `UV_NO_CONFIG` (0.2.30)
//!   read the discovered files instead, so with either variable those
//!   files must hold no cache setting.
//! - The system file was added in 0.4.26, `UV_NO_SYSTEM_CONFIG` skips it only
//!   from 0.11.16, and before 0.12.20 an empty `XDG_CONFIG_DIRS` entry ended
//!   the search: a system file never supplies the folder, and every
//!   candidate must hold no cache setting.
//! - Before 0.12.24 `UV_NO_CACHE=false` did not override a configured
//!   `no-cache`, so any configured `no-cache = true` is unknown.
//! - From 0.11.21 uv refuses to run inside its cache, so a folder holding
//!   the working directory is not stated.
//!
//! Unsupported: a config file's other settings are not validated, so one
//! uv rejects (an unknown key, a failed `required-version` is the exception
//! Nah checks for) makes uv print nothing where Nah states the folder.

use std::collections::BTreeMap;

use effinterp_proto::{ObservationOutcome, OsDialect, PathKind, ProvenanceRef};

use super::pip_cache::{strtobool, unlinked_path};
use crate::builder::{PlanBuilder, WrittenSource};
use crate::models::InvocationCtx;
use crate::models::cache_query::{
    CacheQueryInstallation, observed_in_work_location, observed_setting_file,
};
use crate::models::common::known_environment_value;
use crate::program_roles::folder_printer::prints_cache;
use crate::word::Word;

/// Every variable that can change what `uv cache dir` prints.
const UV_CACHE_ENVIRONMENT: [&str; 13] = [
    "UV_CACHE_DIR",
    "UV_NO_CACHE",
    "UV_CONFIG_FILE",
    "UV_NO_CONFIG",
    "UV_WORKING_DIR",
    "UV_WORKING_DIRECTORY",
    "UV_PROJECT",
    "HOME",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_CONFIG_DIRS",
    "FORCE_COLOR",
    "CLICOLOR_FORCE",
];

/// The options of one `uv cache dir` invocation that bear on its output.
#[derive(Default)]
struct UvCacheQuery {
    cache_dir: Option<String>,
    config_file: Option<String>,
    no_config: bool,
    /// An option under which uv prints no folder Nah can name: a temporary
    /// cache, silenced or coloured output, or another project directory.
    unnamed_output: bool,
}

/// The cache settings one uv configuration file holds.
#[derive(Clone, Default)]
struct UvCacheSettings {
    cache_dir: Option<String>,
    no_cache: Option<bool>,
}

impl UvCacheSettings {
    fn is_empty(&self) -> bool {
        self.cache_dir.is_none() && self.no_cache.is_none()
    }

    /// Settings from a higher layer win key by key.
    fn over(self, lower: Self) -> Self {
        Self {
            cache_dir: self.cache_dir.or(lower.cache_dir),
            no_cache: self.no_cache.or(lower.no_cache),
        }
    }
}

/// Classify the query's literal operands against uv's folder-printer role.
pub(in crate::models) fn is_cache_query(ctx: &InvocationCtx, _program: &str) -> bool {
    uv_cache_query(ctx).is_some()
}

/// Ask for every setting the environment gives, without asserting that
/// the query runs uv.
pub(in crate::models) fn request_settings(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
) {
    for name in UV_CACHE_ENVIRONMENT {
        known_environment_value(builder, ctx, node, name);
    }
}

/// The folder `uv cache dir` prints, when the options, the environment and
/// every configuration file that could apply establish it. uv is a native
/// program: a launcher read as source, or one the observation places where
/// work may have put it, is not taken for uv.
pub(in crate::models) fn printed_cache(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    installation: &CacheQueryInstallation<'_>,
) -> Option<String> {
    let query = uv_cache_query(ctx)?;
    let dialect = ctx.os_dialect(builder);
    if query.unnamed_output
        || installation.source_selected
        || !matches!(dialect, OsDialect::Linux | OsDialect::Macos)
        || observed_in_work_location(builder, ctx, installation)
    {
        return None;
    }
    let cwd = ctx.cwd.filter(|cwd| cwd.starts_with('/'))?;
    let node = installation.certificate;
    // Every variable is read before any is judged, so that one planning
    // asks the host for all that are unknown.
    let environment: BTreeMap<&str, Option<Option<String>>> = UV_CACHE_ENVIRONMENT
        .into_iter()
        .map(|name| (name, known_environment_value(builder, ctx, node, name)))
        .collect();
    let variable = |name: &str| environment.get(name).cloned().flatten();
    // An empty value is not read alike by every uv option, so it is unknown.
    let setting = |name: &str| match variable(name)? {
        Some(value) if value.is_empty() => None,
        value => Some(value),
    };
    for name in ["UV_WORKING_DIR", "UV_WORKING_DIRECTORY", "UV_PROJECT"] {
        variable(name)?.is_none().then_some(())?;
    }
    for name in ["FORCE_COLOR", "CLICOLOR_FORCE"] {
        variable(name)?
            .is_none_or(|value| value.is_empty())
            .then_some(())?;
    }
    let flag = |name: &str| match setting(name)? {
        Some(value) => strtobool(&value),
        None => Some(false),
    };
    let file_settings = |file: &str| {
        let path = crate::paths::join_file(Some(cwd), file)?;
        uv_toml_settings(&observed_setting_file(builder, ctx, &path)??)
    };
    // Each source is read only where every higher one is silent, so an
    // unknown lower source cannot withdraw an answer.
    let configuration = match query.config_file {
        Some(file) => file_settings(&file)?,
        None if query.no_config => UvCacheSettings::default(),
        None => {
            let discovered = discovered_settings(builder, ctx, cwd, &variable)?;
            match setting("UV_CONFIG_FILE")? {
                Some(file) => {
                    discovered.is_empty().then_some(())?;
                    file_settings(&file)?
                }
                None if flag("UV_NO_CONFIG")? => {
                    discovered.is_empty().then_some(())?;
                    UvCacheSettings::default()
                }
                None => discovered,
            }
        }
    };
    if flag("UV_NO_CACHE")? || configuration.no_cache == Some(true) {
        return None;
    }
    let explicit = match query.cache_dir {
        Some(folder) => Some(folder),
        None => setting("UV_CACHE_DIR")?,
    };
    let folder = match explicit.or(configuration.cache_dir) {
        Some(folder) => folder,
        None => default_cache(builder, ctx, dialect, &variable)?,
    };
    let inside = std::path::Path::new(&crate::paths::normalize_path(cwd))
        .starts_with(crate::paths::normalize_path(&folder));
    (folder.starts_with('/') && !inside && unlinked_path(builder, ctx, &folder)).then_some(folder)
}

/// uv's own default folder, when the host's home and cache variables
/// establish it.
fn default_cache(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    dialect: OsDialect,
    variable: &dyn Fn(&str) -> Option<Option<String>>,
) -> Option<String> {
    let home = variable("HOME")?.filter(|home| home.starts_with('/'));
    let home = || Some(home.clone()?.trim_end_matches('/').to_owned());
    if dialect == OsDialect::Macos {
        // The legacy folder must be one the host shows and no earlier step
        // of the call changed.
        let legacy = format!("{}/Library/Caches/uv", home()?);
        let observed = matches!(builder.budget().observe_path(&legacy),
            ObservationOutcome::Path(fact) if fact.kind == PathKind::Directory);
        let unchanged = matches!(
            builder.written_source(&legacy, |resource, path| {
                ctx.nest.source_mutation_may_alias(resource, path)
            }),
            WrittenSource::Host
        );
        return (observed && unchanged).then_some(legacy);
    }
    match xdg_folder(variable("XDG_CACHE_HOME")?)? {
        Some(folder) => Some(format!("{folder}/uv")),
        None => Some(format!("{}/.cache/uv", home()?)),
    }
}

/// An XDG folder variable as uv reads it: an absolute value, or none for an
/// unset or empty one. A relative one is unknown, since not every release
/// ignores it.
fn xdg_folder(value: Option<String>) -> Option<Option<String>> {
    match value.filter(|value| !value.is_empty()) {
        Some(folder) if folder.starts_with('/') => {
            Some(Some(folder.trim_end_matches('/').to_owned()))
        }
        Some(_) => None,
        None => Some(None),
    }
}

/// The project and user settings uv discovers, layered, where no system
/// file can hold a cache setting.
fn discovered_settings(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    cwd: &str,
    variable: &dyn Fn(&str) -> Option<Option<String>>,
) -> Option<UvCacheSettings> {
    let home = variable("HOME")?.filter(|home| home.starts_with('/'));
    let config_home = match xdg_folder(variable("XDG_CONFIG_HOME")?)? {
        Some(folder) => folder,
        None => format!("{}/.config", home?.trim_end_matches('/')),
    };
    let user = format!("{config_home}/uv/uv.toml");
    // Every system file any release may read: each `XDG_CONFIG_DIRS`
    // entry, relative ones against the working directory, and both
    // defaults.
    let mut system = vec![
        "/etc/xdg/uv/uv.toml".to_owned(),
        "/etc/uv/uv.toml".to_owned(),
    ];
    for folder in variable("XDG_CONFIG_DIRS")?
        .unwrap_or_default()
        .split(':')
        .filter(|folder| !folder.is_empty())
    {
        system.push(crate::paths::join_file(
            Some(cwd),
            &format!("{folder}/uv/uv.toml"),
        )?);
    }
    // Every file is observed before any is judged, so that one planning
    // asks the host for all that are unknown.
    let ancestors = std::path::Path::new(cwd)
        .ancestors()
        .map(|folder| folder.to_string_lossy().trim_end_matches('/').to_owned())
        .map(|folder| {
            let file =
                |name: &str| observed_setting_file(builder, ctx, &format!("{folder}/{name}"));
            (folder.clone(), file("uv.toml"), file("pyproject.toml"))
        })
        .collect::<Vec<_>>();
    let user = observed_setting_file(builder, ctx, &user);
    let system = system
        .iter()
        .map(|file| observed_setting_file(builder, ctx, file))
        .collect::<Vec<_>>();

    let mut project_files = Vec::new();
    for (folder, uv_toml, pyproject) in ancestors {
        let settings = match (uv_toml?, pyproject?) {
            (None, None) => continue,
            (Some(text), _) => uv_toml_settings(&text)?,
            (None, Some(text)) => pyproject_settings(&text)?,
        };
        project_files.push((folder, settings));
    }
    let project = match project_files.as_slice() {
        files if files.iter().all(|(_, settings)| settings.is_empty()) => {
            UvCacheSettings::default()
        }
        [(folder, settings)] if folder == cwd.trim_end_matches('/') => settings.clone(),
        _ => return None,
    };
    let user = match user? {
        Some(text) => uv_toml_settings(&text)?,
        None => UvCacheSettings::default(),
    };
    for file in system {
        if let Some(text) = file? {
            uv_toml_settings(&text)?.is_empty().then_some(())?;
        }
    }
    Some(project.over(user))
}

fn uv_toml_settings(text: &str) -> Option<UvCacheSettings> {
    table_settings(&text.parse::<toml::Table>().ok()?)
}

/// A `pyproject.toml` without a `[tool.uv]` table configures nothing.
fn pyproject_settings(text: &str) -> Option<UvCacheSettings> {
    let document = text.parse::<toml::Table>().ok()?;
    match document.get("tool").and_then(|tool| tool.get("uv")) {
        Some(uv) => table_settings(uv.as_table()?),
        None => Some(UvCacheSettings::default()),
    }
}

/// The cache settings of one table. A `required-version` makes the
/// answer depend on the uv release, which Nah cannot know.
fn table_settings(table: &toml::Table) -> Option<UvCacheSettings> {
    if table.contains_key("required-version") {
        return None;
    }
    Some(UvCacheSettings {
        cache_dir: match table.get("cache-dir") {
            Some(value) => Some(value.as_str()?.to_owned()),
            None => None,
        },
        no_cache: match table.get("no-cache") {
            Some(value) => Some(value.as_bool()?),
            None => None,
        },
    })
}

/// The literal `uv cache dir` query and the options it carries. Any option
/// outside this list leaves the query unclassified.
fn uv_cache_query(ctx: &InvocationCtx) -> Option<UvCacheQuery> {
    let mut query = UvCacheQuery::default();
    let mut operands = Vec::new();
    let mut words = ctx.argv.get(1..)?.iter().map(Word::as_literal);
    while let Some(word) = words.next() {
        let word = word?;
        let (name, inline) = match word.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name, Some(value)),
            _ => (word, None),
        };
        let mut value = || match inline {
            Some(value) => Some(value.to_owned()),
            None => words
                .next()
                .flatten()
                .filter(|value| !value.starts_with('-'))
                .map(str::to_owned),
        };
        match name {
            // clap refuses a single-value option given twice.
            "--cache-dir" => query.cache_dir.replace(value()?).is_none().then_some(())?,
            "--config-file" => query
                .config_file
                .replace(value()?)
                .is_none()
                .then_some(())?,
            "--color" => match value()?.as_str() {
                "never" | "auto" => {}
                "always" => query.unnamed_output = true,
                _ => return None,
            },
            "--directory" | "--project" => {
                value()?;
                query.unnamed_output = true;
            }
            "--no-config" | "--isolated" if inline.is_none() => query.no_config = true,
            "--offline" | "--no-color" | "--no-progress" | "-v" | "--verbose"
                if inline.is_none() => {}
            "-n" | "--no-cache" | "--no-cache-dir" | "-q" | "--quiet" if inline.is_none() => {
                query.unnamed_output = true;
            }
            _ if word.starts_with('-') => return None,
            _ => operands.push(word),
        }
    }
    prints_cache("uv", &operands).then_some(query)
}
