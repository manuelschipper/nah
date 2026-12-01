//! What `pip cache dir` prints: the folder of pip's cache.
//!
//! The rules are pip 26.3's (pip.pypa.io topics/configuration and
//! topics/caching; `configuration.py`, `cli/parser.py`, `utils/appdirs.py`,
//! `cli/base_command.py` and `commands/cache.py`). pip resolves the folder
//! from `--cache-dir` or `--no-cache-dir`, over `PIP_*` variables, over the
//! `[cache]` and then `[global]` sections of its configuration files:
//! global, user, site (`pip.conf` in the interpreter's `sys.prefix`) and
//! `PIP_CONFIG_FILE`, each overriding the last (`/dev/null` loads none).
//! A `no-cache-dir` with any valid value from a file or variable disables
//! the cache, which pip then refuses to print. Unset, the folder is
//! `user_cache_dir("pip")`. pip prints it through `realpath`, as an info
//! message that `-q` or a configured `quiet` suppresses.
//!
//! A PATH certificate names a file, not a pip version. Versions differ: pip
//! 26.2 and later read `XDG_CACHE_HOME`, `XDG_DATA_HOME` and
//! `XDG_DATA_DIRS` on macOS, earlier ones do not, and before platformdirs an
//! empty or relative XDG value named a relative folder. So the folder is
//! stated only where every release since 20.1 (which added `pip cache dir`)
//! agrees: every candidate file of every release is observed absent, or
//! read without a cache setting unless it is certainly loaded. The site
//! file needs the interpreter, so the selected launcher must be pip's own
//! console script, whose shebang names it, and the pip that interpreter
//! imports must be its own (`installed_interpreter`). A `pip config set`,
//! `unset` or `edit` earlier in the call states its write
//! (`record_pip_settings_writes`), so the files are no longer the host's.
//!
//! Unsupported: pip disables the cache when the folder's first existing
//! ancestor is not writable (`check_path_owner`), and fails on an invalid
//! value of any other option; Nah observes neither, so pip may then print
//! nothing where Nah states the folder.

use std::collections::BTreeMap;

use effinterp_proto::{ObservationOutcome, OsDialect, PathKind, ProvenanceRef};

use crate::builder::{PlanBuilder, WrittenSource};
use crate::models::InvocationCtx;
use crate::models::cache_query::{
    CacheQueryInstallation, observed_in_work_location, observed_setting_file, setting_file_absent,
};
use crate::models::common::known_environment_value;
use crate::nest::SourceSearchObservation;
use crate::program_roles::folder_printer::prints_cache;
use crate::word::Word;

/// State the settings file a `pip config set`, `unset` or `edit` writes, so
/// that a later `pip cache dir` in the same call does not read the files as
/// the host had them. pip writes the user file, or the global or site file
/// under `--global` or `--site`, or the site file wherever it already exists
/// (`_determine_file` in `commands/configuration.py`); the site file lies in
/// the interpreter's prefix, so the write is unresolved.
pub(in crate::models) fn record_pip_settings_writes(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
) {
    let dashed = |word: &Word| word.as_literal().is_some_and(|text| text.starts_with('-'));
    let operands = (1..ctx.argv.len())
        .filter(|&at| !dashed(&ctx.argv[at]))
        .collect::<Vec<_>>();
    // The command is the first operand, or the next one when the first may
    // be the value of a general option before it (`pip --log x config`).
    let may_be_value = |at: usize| {
        ctx.argv[at - 1]
            .as_literal()
            .is_some_and(|text| text.starts_with('-') && !text.contains('='))
    };
    let candidates = match operands.as_slice() {
        [first, second, ..] if may_be_value(*first) => vec![*first, *second],
        [first, ..] => vec![*first],
        [] => Vec::new(),
    };
    // A command or action spelled by a variable may be any of them; an
    // action may follow an option's value (`config --editor vim edit`).
    let writes = |at: usize| match ctx.argv[at].as_literal() {
        Some("config") => operands.iter().filter(|&&later| later > at).any(|&later| {
            ctx.argv[later]
                .as_literal()
                .is_none_or(|action| matches!(action, "set" | "unset" | "edit"))
        }),
        Some(_) => false,
        None => true,
    };
    if let Some(at) = candidates.into_iter().find(|&at| writes(at)) {
        crate::models::common::arg_effect(
            builder,
            ctx,
            model_node,
            u32::try_from(at).unwrap_or(u32::MAX),
            "filesystem.write",
            crate::value::unresolved_resource("filesystem"),
            Default::default(),
        );
    }
}

/// The variables that can change what `pip cache dir` prints on every
/// system, then on Linux and on macOS.
const PIP_CACHE_ENVIRONMENT: [&str; 11] = [
    "PIP_CACHE_DIR",
    "PIP_NO_CACHE_DIR",
    "PIP_VERBOSE",
    "PIP_QUIET",
    "PIP_PYTHON",
    "PIP_CONFIG_FILE",
    "HOME",
    "XDG_CACHE_HOME",
    "PYTHONHOME",
    "PYTHONUSERBASE",
    "PYTHONPATH",
];
const PIP_CACHE_ENVIRONMENT_LINUX: [&str; 2] = ["XDG_CONFIG_HOME", "XDG_CONFIG_DIRS"];
const PIP_CACHE_ENVIRONMENT_MACOS: [&str; 4] = [
    "XDG_DATA_HOME",
    "XDG_DATA_DIRS",
    "PYTHONEXECUTABLE",
    "__PYVENV_LAUNCHER__",
];

/// The settings, by pip's normalized name, that change the printed folder
/// or whether pip prints it. `python` reruns pip under another interpreter.
const PIP_CACHE_SETTINGS: [&str; 5] = ["cache-dir", "no-cache-dir", "verbose", "quiet", "python"];

/// The statements of pip's console-script launchers, as distlib, installer
/// and uv write them, with `'` read as `"`.
const PIP_LAUNCHER_STATEMENTS: [&str; 11] = [
    "import re",
    "import sys",
    "from pip._internal.cli.main import main",
    "if __name__ == \"__main__\":",
    "sys.argv[0] = re.sub(r\"(-script\\.pyw|\\.exe)?$\", \"\", sys.argv[0])",
    "if sys.argv[0].endswith(\".exe\"):",
    "if sys.argv[0].endswith(\"-script.pyw\"):",
    "elif sys.argv[0].endswith(\".exe\"):",
    "sys.argv[0] = sys.argv[0][:-4]",
    "sys.argv[0] = sys.argv[0][:-11]",
    "sys.exit(main())",
];

/// The options of one `pip cache dir` invocation that bear on its output.
#[derive(Default)]
struct PipCacheQuery {
    /// The last `--cache-dir` (`Some(Some)`) or `--no-cache-dir` (`Some(None)`).
    cache_dir: Option<Option<String>>,
    /// `--isolated` ignores `PIP_*` variables and user configuration.
    isolated: bool,
}

/// Classify the query's literal operands against pip's folder-printer role.
pub(in crate::models) fn is_cache_query(ctx: &InvocationCtx, program: &str) -> bool {
    pip_cache_query(ctx, program).is_some()
}

/// Ask for every setting the environment gives, without asserting that
/// the query runs pip.
pub(in crate::models) fn request_settings(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
) {
    let dialect = ctx.os_dialect(builder);
    for name in pip_environment(dialect) {
        known_environment_value(builder, ctx, node, name);
    }
}

fn pip_environment(dialect: OsDialect) -> impl Iterator<Item = &'static str> {
    let platform: &[&str] = match dialect {
        OsDialect::Linux => &PIP_CACHE_ENVIRONMENT_LINUX,
        OsDialect::Macos => &PIP_CACHE_ENVIRONMENT_MACOS,
        _ => &[],
    };
    PIP_CACHE_ENVIRONMENT
        .into_iter()
        .chain(platform.iter().copied())
}

/// The folder `pip cache dir` prints, when the options, the environment,
/// the launcher's interpreter and every configuration file that could load
/// establish it.
pub(in crate::models) fn printed_cache(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    installation: &CacheQueryInstallation<'_>,
) -> Option<String> {
    let program = ctx.argv.first()?.as_literal()?;
    let query = pip_cache_query(ctx, program)?;
    let dialect = ctx.os_dialect(builder);
    if !matches!(dialect, OsDialect::Linux | OsDialect::Macos)
        || observed_in_work_location(builder, ctx, installation)
    {
        return None;
    }
    let cwd = ctx.cwd.filter(|cwd| cwd.starts_with('/'))?;
    let node = installation.certificate;
    // Every variable is read before any is judged, so that one planning
    // asks the host for all that are unknown.
    let environment: BTreeMap<&str, Option<Option<String>>> = pip_environment(dialect)
        .map(|name| (name, known_environment_value(builder, ctx, node, name)))
        .collect();
    let variable = |name: &str| environment.get(name).cloned().flatten();
    // Python's environment decides which `sys.prefix` and which pip package
    // the launcher's interpreter runs with; an empty PYTHONPATH adds nothing.
    let python_variables: &[&str] = if dialect == OsDialect::Macos {
        &[
            "PYTHONHOME",
            "PYTHONUSERBASE",
            "PYTHONEXECUTABLE",
            "__PYVENV_LAUNCHER__",
        ]
    } else {
        &["PYTHONHOME", "PYTHONUSERBASE"]
    };
    for name in python_variables {
        variable(name)?.is_none().then_some(())?;
    }
    variable("PYTHONPATH")?
        .is_none_or(|value| value.is_empty())
        .then_some(())?;
    let home = variable("HOME")?.filter(|home| home.starts_with('/'));
    let home = home.as_deref().map(|home| home.trim_end_matches('/'));
    let interpreter = launcher_interpreter(builder, ctx, installation)?;
    let real = installed_interpreter(builder, ctx, &interpreter, node, dialect, home?)?;

    let mut items = configured_settings(
        builder,
        ctx,
        dialect,
        cwd,
        home,
        &interpreter,
        &real,
        &variable,
    )?;
    if !query.isolated {
        items.extend(environment_settings(ctx, &variable)?);
    } else if variable("PIP_PYTHON")?.is_some_and(|value| !value.is_empty()) {
        // The main parser reads `PIP_PYTHON` even under `--isolated`.
        return None;
    }
    // Empty values are skipped; a `no-cache-dir` wins over every
    // `cache-dir` from the files and variables.
    let mut configured = None;
    let mut disabled = false;
    for (key, value) in items.into_iter().filter(|(_, value)| !value.is_empty()) {
        match key.as_str() {
            "cache-dir" => configured = Some(value),
            "no-cache-dir" => {
                strtobool(&value)?;
                disabled = true;
            }
            _ => return None,
        }
    }
    let folder = match query.cache_dir {
        Some(cache_dir) => cache_dir?,
        None if disabled => return None,
        None => match configured {
            Some(folder) => folder,
            None => default_cache(dialect, home, &variable)?,
        },
    };
    // `expanduser`, then `realpath` against the working directory.
    let folder = match folder.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => format!("{}{rest}", home?),
        Some(_) => return None,
        None => folder,
    };
    if folder.is_empty() || folder.split('/').any(|part| part == "." || part == "..") {
        return None;
    }
    let folder = crate::paths::join_file(Some(cwd), &folder)?;
    unlinked_path(builder, ctx, &folder).then_some(folder)
}

/// pip's default folder, `user_cache_dir("pip")`, where every release
/// agrees on it.
fn default_cache(
    dialect: OsDialect,
    home: Option<&str>,
    variable: &dyn Fn(&str) -> Option<Option<String>>,
) -> Option<String> {
    let xdg = variable("XDG_CACHE_HOME")?;
    match dialect {
        // Only pip 26.2 and later read an absolute XDG_CACHE_HOME on macOS.
        OsDialect::Macos
            if xdg
                .as_deref()
                .is_some_and(|xdg| xdg.trim().starts_with('/')) =>
        {
            None
        }
        OsDialect::Macos => Some(format!("{}/Library/Caches/pip", home?)),
        _ => match xdg {
            None => Some(format!("{}/.cache/pip", home?)),
            Some(xdg) => absolute_xdg(&xdg).map(|xdg| format!("{xdg}/pip")),
        },
    }
}

/// An XDG folder every release reads alike: absolute, without the
/// surrounding space only newer platformdirs strip.
fn absolute_xdg(value: &str) -> Option<&str> {
    (value.starts_with('/') && value.trim() == value).then(|| value.trim_end_matches('/'))
}

/// The configuration files' cache settings, in the order pip applies them
/// (`[global]`, then `[cache]`). A file whose loading Nah cannot establish
/// must hold none, and every file must be observed absent or read.
#[allow(clippy::too_many_arguments)]
fn configured_settings(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    dialect: OsDialect,
    cwd: &str,
    home: Option<&str>,
    interpreter: &str,
    real: &str,
    variable: &dyn Fn(&str) -> Option<Option<String>>,
) -> Option<Vec<(String, String)>> {
    let environment_file = variable("PIP_CONFIG_FILE")?;
    if environment_file.as_deref() == Some("/dev/null") {
        return Some(Vec::new());
    }
    let (site, mut uncertain) = site_configuration(builder, ctx, interpreter, real)?;
    let home = home?;
    match dialect {
        OsDialect::Macos => {
            uncertain.extend([
                "/Library/Application Support/pip/pip.conf".to_owned(),
                "/opt/homebrew/share/pip/pip.conf".to_owned(),
                "/usr/local/share/pip/pip.conf".to_owned(),
                format!("{home}/.pip/pip.conf"),
                format!("{home}/.config/pip/pip.conf"),
                format!("{home}/Library/Application Support/pip/pip.conf"),
            ]);
            // Homebrew's Python adds its prefix's `share` to the global files.
            for path in [interpreter, real] {
                if let Some((prefix, _)) = path
                    .split_once("/Cellar/python")
                    .or_else(|| path.split_once("/opt/python"))
                {
                    uncertain.push(format!("{prefix}/share/pip/pip.conf"));
                }
            }
            if let Some(data) = variable("XDG_DATA_HOME")? {
                if let Some(data) = absolute_xdg(&data) {
                    uncertain.push(format!("{data}/pip/pip.conf"));
                } else if data.trim().starts_with('/') {
                    return None;
                }
            }
            for folder in variable("XDG_DATA_DIRS")?.unwrap_or_default().split(':') {
                if let Some(folder) = absolute_xdg(folder) {
                    uncertain.push(format!("{folder}/pip/pip.conf"));
                } else if folder.trim().starts_with('/') {
                    return None;
                }
            }
        }
        _ => {
            let folders = variable("XDG_CONFIG_DIRS")?.unwrap_or_default();
            if !folders.trim().is_empty() {
                for folder in folders.split(':') {
                    uncertain.push(format!("{}/pip/pip.conf", absolute_xdg(folder)?));
                }
            } else {
                uncertain.push("/etc/xdg/pip/pip.conf".to_owned());
            }
            uncertain.push("/etc/pip.conf".to_owned());
            uncertain.push(format!("{home}/.pip/pip.conf"));
            uncertain.push(match variable("XDG_CONFIG_HOME")? {
                None => format!("{home}/.config/pip/pip.conf"),
                Some(config) => format!("{}/pip/pip.conf", absolute_xdg(&config)?),
            });
        }
    }
    let environment_file = match environment_file.filter(|file| !file.is_empty()) {
        Some(file) => Some(crate::paths::join_file(Some(cwd), &file)?),
        None => None,
    };
    // Every file is observed before any is judged, so that one planning
    // asks the host for all that are unknown.
    let read = |file: &String| {
        let contents = observed_setting_file(builder, ctx, file)?;
        // The shell's default echo can interpret backslashes differently
        // across dialects. A predicted settings file with undecoded
        // backslashes is not sufficient to establish pip's settings.
        if contents.as_ref().is_some_and(|text| text.contains('\\'))
            && !matches!(
                builder.written_source(file, |resource, path| {
                    ctx.nest.source_mutation_may_alias(resource, path)
                }),
                WrittenSource::Host
            )
        {
            return None;
        }
        Some(contents)
    };
    let uncertain = uncertain.iter().map(read).collect::<Vec<_>>();
    let certain = site
        .iter()
        .chain(&environment_file)
        .map(read)
        .collect::<Vec<_>>();
    for file in uncertain {
        if let Some(text) = file? {
            pip_config_settings(&text)?.is_empty().then_some(())?;
        }
    }
    // A later file's value replaces an earlier one's for the same key.
    let mut merged: BTreeMap<(String, String), String> = BTreeMap::new();
    for file in certain {
        if let Some(text) = file? {
            merged.extend(pip_config_settings(&text)?);
        }
    }
    let mut ordered = merged.into_iter().collect::<Vec<_>>();
    ordered.sort_by_key(|((section, _), _)| section != "global");
    Some(
        ordered
            .into_iter()
            .map(|((_, key), value)| (key, value))
            .collect(),
    )
}

/// Where the interpreter keeps its site configuration: the `sys.prefix`
/// certainly in effect, or else every folder it may be, each of which must
/// hold no cache setting; and the interpreter's real file. A virtual environment's `pyvenv.cfg` one level
/// above the interpreter fixes `sys.prefix` there; without one, the prefix
/// is two levels above the interpreter's real file, named `python3.N`.
fn site_configuration(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    interpreter: &str,
    real: &str,
) -> Option<(Option<String>, Vec<String>)> {
    let bin = interpreter.rsplit_once('/')?.0;
    let parent = bin.rsplit_once('/')?.0;
    let present = |path: &str| {
        matches!(builder.budget().observe_path(path),
            ObservationOutcome::Path(fact) if fact.kind == PathKind::File)
            && unchanged(builder, ctx, path)
    };
    let venv = format!("{parent}/pyvenv.cfg");
    let beside = format!("{bin}/pyvenv.cfg");
    let file = |prefix: &str| format!("{}/pip.conf", if prefix.is_empty() { "" } else { prefix });
    if present(&venv) {
        return Some((Some(file(parent)), Vec::new()));
    }
    // Python 3.11 and later take the interpreter's own folder as the
    // prefix when `pyvenv.cfg` sits there; earlier ones its parent.
    if present(&beside) {
        return Some((None, vec![file(bin), file(parent)]));
    }
    if !setting_file_absent(builder, ctx, &venv) || !setting_file_absent(builder, ctx, &beside) {
        return None;
    }
    let real_bin = real.rsplit_once('/')?.0;
    Some((None, vec![file(real_bin.rsplit_once('/')?.0)]))
}

/// The real file of the launcher's interpreter, when it is an installed
/// `python3.N` whose own pip package is the one imported. The pip package
/// lives below the interpreter's prefix, so an interpreter where work may
/// have put it is refused. Python puts the user site
/// (`site.getusersitepackages()`) before its own site-packages: a pip
/// there, of any release, or its startup `.pth` files would run instead.
/// With `PYTHONUSERBASE` unset, the user site is
/// `~/Library/Python/3.N/lib/python/site-packages` for a macOS framework
/// build and `~/.local/lib/python3.N/site-packages` otherwise; every one
/// that may apply must be observed absent. Homebrew's Python refuses
/// `pip install --user` (PEP 668), so its user site is ordinarily absent.
fn installed_interpreter(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    interpreter: &str,
    node: ProvenanceRef,
    dialect: OsDialect,
    home: &str,
) -> Option<String> {
    let real = match builder.budget().observe_path(interpreter) {
        ObservationOutcome::Path(fact) => fact.followed.known()?.path.clone(),
        _ => return None,
    };
    let interpreter_installation = CacheQueryInstallation {
        entry: interpreter,
        path: &real,
        certificate: node,
        source_selected: false,
    };
    if observed_in_work_location(builder, ctx, &interpreter_installation) {
        return None;
    }
    let version = real.rsplit_once('/')?.1.strip_prefix("python3.")?;
    if version.is_empty() || !version.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let mut user_sites = vec![format!("{home}/.local/lib/python3.{version}/site-packages")];
    if dialect == OsDialect::Macos {
        user_sites.push(format!(
            "{home}/Library/Python/3.{version}/lib/python/site-packages"
        ));
    }
    user_sites
        .iter()
        .all(|site| setting_file_absent(builder, ctx, site))
        .then_some(real)
}

/// The interpreter a PATH-selected pip launcher names, when its bytes are
/// one of pip's own console scripts. The launch runs this file wherever it
/// lives, so it is read as a launched executable.
fn launcher_interpreter(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    installation: &CacheQueryInstallation<'_>,
) -> Option<String> {
    let SourceSearchObservation::Found { bytes, .. } = ctx.nest.observe_source_search(
        builder,
        &[(crate::SourceNamespace::Host, installation.path.to_owned())],
        crate::SourcePurpose::LaunchedExecutable,
    ) else {
        return None;
    };
    let text = std::str::from_utf8(&bytes).ok()?;
    let mut lines = text.lines();
    let interpreter = lines.next()?.strip_prefix("#!")?;
    if !interpreter.starts_with('/') || interpreter.contains(char::is_whitespace) {
        return None;
    }
    let mut runs_main = false;
    for line in lines.map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let statement = line.replace('\'', "\"");
        if !PIP_LAUNCHER_STATEMENTS.contains(&statement.as_str()) {
            return None;
        }
        runs_main |= statement == "sys.exit(main())";
    }
    runs_main.then(|| interpreter.to_owned())
}

/// The cache settings `PIP_*` variables give, by pip's normalized name.
/// pip reads every variable whose name starts with `PIP_`, the rest of the
/// name in any case; the usual spelling is asked for, and every other
/// spelling the call knows must agree with it.
fn environment_settings(
    ctx: &InvocationCtx,
    variable: &dyn Fn(&str) -> Option<Option<String>>,
) -> Option<Vec<(String, String)>> {
    let mut settings = Vec::new();
    for key in PIP_CACHE_SETTINGS {
        let usual = format!("PIP_{}", key.to_ascii_uppercase().replace('-', "_"));
        let mut values = vec![variable(&usual)?];
        for name in ctx.nest.environment_names() {
            if name != usual
                && name
                    .strip_prefix("PIP_")
                    .is_some_and(|rest| pip_setting_name(rest) == key)
            {
                match ctx.environment_value(&name) {
                    Some(effinterp_proto::ResourceExpr::Literal { value }) => {
                        values.push(Some(value))
                    }
                    _ => return None,
                }
            }
        }
        let mut set = values.into_iter().flatten();
        if let Some(value) = set.next() {
            set.all(|other| other == value).then_some(())?;
            settings.push((key.to_owned(), value));
        }
    }
    Some(settings)
}

/// pip's normalized setting name (`_normalize_name`).
fn pip_setting_name(name: &str) -> String {
    let name = name.to_lowercase().replace('_', "-");
    name.strip_prefix("--").unwrap_or(&name).to_owned()
}

/// The cache settings of a pip configuration file, keyed by section and
/// normalized name, read the way `configparser.RawConfigParser` reads it.
/// A file pip would reject, or one whose cache settings it could read
/// otherwise (a `DEFAULT` or `:env:` section, a continued value), is unknown.
fn pip_config_settings(text: &str) -> Option<BTreeMap<(String, String), String>> {
    // Python reads the file with universal newlines, so a lone CR ends a
    // line, and its `strip()` takes U+001C..U+001F for spaces where Rust's
    // `trim` does not.
    if text.split("\r\n").any(|part| part.contains('\r'))
        || text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
    {
        return None;
    }
    let mut settings = BTreeMap::new();
    let mut sections = Vec::new();
    let mut seen = Vec::new();
    let mut section: Option<String> = None;
    let mut continuable = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with(['#', ';']) {
            continue;
        }
        if line.starts_with(char::is_whitespace) {
            // A continuation line extends the value above it.
            continuable.then_some(())?;
            continue;
        }
        if let Some(header) = trimmed.strip_prefix('[') {
            let name = header[..header.rfind(']')?].to_owned();
            if sections.contains(&name) {
                return None;
            }
            sections.push(name.clone());
            section = Some(name);
            continuable = false;
            continue;
        }
        let split = trimmed.find(['=', ':'])?;
        let key = pip_setting_name(trimmed[..split].trim());
        let value = trimmed[split + 1..].trim().to_owned();
        let section = section.clone()?;
        if key.is_empty() || seen.contains(&(section.clone(), key.clone())) {
            return None;
        }
        seen.push((section.clone(), key.clone()));
        let cache_setting = PIP_CACHE_SETTINGS.contains(&key.as_str());
        // configparser lends a `DEFAULT` section to every other one and
        // keeps the spaces of a header; pip files an `:env:` section's
        // values with the `PIP_*` variables, even under `--isolated`.
        if cache_setting
            && (matches!(section.as_str(), "DEFAULT" | ":env:") || section.trim() != section)
        {
            return None;
        }
        continuable = !cache_setting;
        if cache_setting && matches!(section.as_str(), "global" | "cache") {
            settings.insert((section, key), value);
        }
    }
    Some(settings)
}

/// pip's `strtobool`, whose spellings clap's `BoolishValueParser` for uv's
/// flags shares; None for a value either rejects.
pub(super) fn strtobool(value: &str) -> Option<bool> {
    match value.to_lowercase().as_str() {
        "y" | "yes" | "t" | "true" | "on" | "1" => Some(true),
        "n" | "no" | "f" | "false" | "off" | "0" => Some(false),
        _ => None,
    }
}

/// Whether `realpath` leaves `path` as spelled: the host shows no link
/// on it and no earlier step of the call changed it.
pub(super) fn unlinked_path(builder: &PlanBuilder, ctx: &InvocationCtx, path: &str) -> bool {
    let observed = match builder.budget().observe_path(path) {
        ObservationOutcome::Path(fact) => match fact.kind {
            PathKind::Missing => fact.entry == path,
            PathKind::Directory | PathKind::File => fact
                .followed
                .known()
                .is_some_and(|target| target.path == path),
            _ => false,
        },
        _ => false,
    };
    observed && unchanged(builder, ctx, path)
}

fn unchanged(builder: &PlanBuilder, ctx: &InvocationCtx, path: &str) -> bool {
    matches!(
        builder.written_source(path, |resource, path| {
            ctx.nest.source_mutation_may_alias(resource, path)
        }),
        WrittenSource::Host
    )
}

/// The literal `pip cache dir` query and the options it carries. pip reads
/// its general options before and after the subcommand; any option outside
/// this list leaves the query unclassified.
fn pip_cache_query(ctx: &InvocationCtx, program: &str) -> Option<PipCacheQuery> {
    let mut query = PipCacheQuery::default();
    let mut operands = Vec::new();
    let mut words = ctx.argv.get(1..)?.iter().map(Word::as_literal);
    while let Some(word) = words.next() {
        let word = word?;
        match word.split_once('=') {
            Some(("--cache-dir", value)) => query.cache_dir = Some(Some(value.to_owned())),
            _ => match word {
                // optparse takes the next word as the value, whatever it is.
                "--cache-dir" => query.cache_dir = Some(Some(words.next()??.to_owned())),
                "--no-cache-dir" => query.cache_dir = Some(None),
                "--isolated" => query.isolated = true,
                "--disable-pip-version-check" | "--no-color" | "--no-input" => {}
                _ if word.starts_with('-') => return None,
                _ => operands.push(word),
            },
        }
    }
    prints_cache(program, &operands).then_some(query)
}
