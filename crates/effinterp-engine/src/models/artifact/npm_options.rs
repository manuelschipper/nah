use std::collections::{BTreeMap, BTreeSet};

use effinterp_proto::{BoundaryReason, ProvenanceRef, ResourceExpr};

use super::artifact_effects::artifact_boundary;
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::word::Word;

/// npm 11's configuration keys whose values are not booleans, from its
/// config definitions. nopt reads the word after a bare `--<key>` as the
/// value; every other key, npm's booleans and undefined keys alike, takes at
/// most a following `true` or `false`.
const NPM_VALUE_KEYS: &[&str] = &[
    "_auth",
    "access",
    "also",
    "audit-level",
    "auth-type",
    "before",
    "ca",
    "cache",
    "cache-max",
    "cache-min",
    "cafile",
    "call",
    "cert",
    "cidr",
    "cpu",
    "depth",
    "diff",
    "diff-dst-prefix",
    "diff-src-prefix",
    "diff-unified",
    "editor",
    "expect-result-count",
    "fetch-retries",
    "fetch-retry-factor",
    "fetch-retry-maxtimeout",
    "fetch-retry-mintimeout",
    "fetch-timeout",
    "git",
    "globalconfig",
    "heading",
    "https-proxy",
    "include",
    "init-author-email",
    "init-author-name",
    "init-author-url",
    "init-license",
    "init-module",
    "init-type",
    "init-version",
    "install-strategy",
    "key",
    "libc",
    "local-address",
    "location",
    "lockfile-version",
    "loglevel",
    "logs-dir",
    "logs-max",
    "maxsockets",
    "message",
    "node-gyp",
    "node-options",
    "noproxy",
    "omit",
    "only",
    "os",
    "otp",
    "pack-destination",
    "package",
    "prefix",
    "preid",
    "provenance-file",
    "proxy",
    "registry",
    "replace-registry-host",
    "save-prefix",
    "sbom-format",
    "sbom-type",
    "scope",
    "script-shell",
    "searchexclude",
    "searchlimit",
    "searchopts",
    "searchstaleness",
    "shell",
    "sso-poll-frequency",
    "sso-type",
    "tag",
    "tag-version-prefix",
    "umask",
    "user-agent",
    "userconfig",
    "viewer",
    "which",
    "workspace",
];

/// npm 11's boolean configuration keys, including those whose type also
/// admits a string (`browser`, `color`). A key in neither list is not
/// understood.
const NPM_BOOLEAN_KEYS: &[&str] = &[
    "all",
    "allow-same-version",
    "audit",
    "bin-links",
    "browser",
    "color",
    "commit-hooks",
    "description",
    "dev",
    "diff-ignore-all-space",
    "diff-name-only",
    "diff-no-prefix",
    "diff-text",
    "dry-run",
    "engine-strict",
    "expect-results",
    "force",
    "foreground-scripts",
    "format-package-lock",
    "fund",
    "git-tag-version",
    "global",
    "global-style",
    "if-present",
    "ignore-scripts",
    "include-staged",
    "include-workspace-root",
    "init-private",
    "install-links",
    "json",
    "legacy-bundling",
    "legacy-peer-deps",
    "link",
    "long",
    "offline",
    "omit-lockfile-deps",
    "omit-lockfile-registry-resolved",
    "optional",
    "package-lock",
    "package-lock-only",
    "parseable",
    "prefer-dedupe",
    "prefer-offline",
    "prefer-online",
    "production",
    "progress",
    "provenance",
    "read-only",
    "rebuild-bundle",
    "save",
    "save-bundle",
    "save-dev",
    "save-exact",
    "save-optional",
    "save-peer",
    "save-prod",
    "shrinkwrap",
    "sign-git-commit",
    "sign-git-tag",
    "strict-peer-deps",
    "strict-ssl",
    "timing",
    "unicode",
    "update-notifier",
    "usage",
    "version",
    "versions",
    "workspaces",
    "workspaces-update",
    "yes",
];

/// npm 11's shorthands, which nopt expands before it reads a flag.
const NPM_SHORTHANDS: &[(&str, &[&str])] = &[
    ("?", &["--usage"]),
    ("B", &["--save-bundle"]),
    ("C", &["--prefix"]),
    ("D", &["--save-dev"]),
    ("E", &["--save-exact"]),
    ("H", &["--usage"]),
    ("O", &["--save-optional"]),
    ("P", &["--save-prod"]),
    ("S", &["--save"]),
    ("a", &["--all"]),
    ("c", &["--call"]),
    ("d", &["--loglevel", "info"]),
    ("dd", &["--loglevel", "verbose"]),
    ("ddd", &["--loglevel", "silly"]),
    ("desc", &["--description"]),
    ("enjoy-by", &["--before"]),
    ("f", &["--force"]),
    ("g", &["--global"]),
    ("h", &["--usage"]),
    ("help", &["--usage"]),
    ("iwr", &["--include-workspace-root"]),
    ("l", &["--long"]),
    ("local", &["--no-global"]),
    ("m", &["--message"]),
    ("n", &["--no-yes"]),
    ("no", &["--no-yes"]),
    ("p", &["--parseable"]),
    ("porcelain", &["--parseable"]),
    ("q", &["--loglevel", "warn"]),
    ("quiet", &["--loglevel", "warn"]),
    ("readonly", &["--read-only"]),
    ("reg", &["--registry"]),
    ("s", &["--loglevel", "silent"]),
    ("silent", &["--loglevel", "silent"]),
    ("v", &["--version"]),
    ("verbose", &["--loglevel", "verbose"]),
    ("w", &["--workspace"]),
    ("ws", &["--workspaces"]),
    ("y", &["--yes"]),
];

fn npm_key(key: &str) -> bool {
    NPM_VALUE_KEYS.contains(&key) || NPM_BOOLEAN_KEYS.contains(&key)
}

/// A conservative reading of npm's command line. It reads exact spellings
/// of npm 11's keys such as `--<value-key> <value>`,
/// `--<value-key>=<value>`, `--<boolean>`, `--<boolean>=true|false`,
/// `--<boolean> true|false` and `--no-<boolean>`. It reads whole-word
/// shorthands and combinations of the force and log-level letters.
/// Abbreviations, other combined shorthands, repeated negations, case
/// variants, and undefined or symbolic keys stay unresolved. An unresolved
/// option can consume a following `true` or `false` or leave the next
/// operand uncertain. Callers keep the request or lifecycle it could hide
/// and add an unresolved-arguments boundary. Its settings remain unproven.
#[derive(Default)]
pub(in crate::models) struct NpmOptions {
    values: BTreeMap<String, Word>,
    /// Value keys named in an exact spelling, whether or not their value was
    /// read.
    named: BTreeSet<String>,
    booleans: BTreeMap<String, bool>,
    /// The last exact spelling of each boolean, by argv index.
    pub(in crate::models) boolean_positions: BTreeMap<String, usize>,
    /// npm's repeatable `--workspace` selections.
    workspaces: Vec<Word>,
    /// Option and value positions, followed by the value itself.
    pub(in crate::models) packages: Vec<(usize, usize, Word)>,
    pub(in crate::models) call: Option<(usize, usize, Word)>,
    pub(in crate::models) registry_position: Option<(usize, usize)>,
    pub(in crate::models) separator: Option<usize>,
    pub(in crate::models) operands: Vec<usize>,
    /// Literal operands nopt leaves after splitting a boolean's attached value.
    pub(in crate::models) boolean_operands: BTreeMap<usize, (String, Word)>,
    /// Words read as operands that npm may not read as operands: one right
    /// after an unresolved option may be its value, and a symbolic one may
    /// expand to an option.
    pub(in crate::models) maybe_values: BTreeSet<usize>,
    /// An option word this reading does not understand appeared.
    pub(in crate::models) unresolved: bool,
    pub(in crate::models) unresolved_flags: Vec<(usize, String)>,
    /// A symbolic word appeared, which may expand to any option or to `--`.
    symbolic: bool,
}

/// How far npm's layered configuration establishes one boolean key.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(in crate::models) enum NpmSetting {
    /// Nothing at this layer sets it.
    Unset,
    /// Set true in one of the exact spellings.
    Proven,
    /// Set false in one of the exact spellings.
    False,
    /// Set, or possibly set, in a way this reading does not prove.
    Unproven,
}

impl NpmOptions {
    pub(in crate::models) fn text(&self, key: &str) -> Option<&str> {
        self.values.get(key).and_then(Word::as_literal)
    }
    /// The command line's setting of the boolean `key`.
    pub(in crate::models) fn setting(&self, key: &str) -> NpmSetting {
        let position = self.boolean_positions.get(key).copied();
        if self.symbolic
            || self.unresolved_flags.iter().any(|(index, flag)| {
                if position.is_some_and(|position| *index < position) {
                    return false;
                }
                let lower = flag.to_ascii_lowercase();
                let Some(mut flag) = lower.strip_prefix("--") else {
                    // Only long options can be ruled out as shorthands.
                    return true;
                };
                while let Some(rest) = flag.strip_prefix("no-") {
                    flag = rest;
                }
                key.starts_with(flag)
            })
        {
            NpmSetting::Unproven
        } else {
            match self.booleans.get(key) {
                Some(true) => NpmSetting::Proven,
                Some(false) => NpmSetting::False,
                None => NpmSetting::Unset,
            }
        }
    }
    /// Whether npm certainly prints usage or its version and exits.
    pub(in crate::models) fn prints_only(&self) -> bool {
        ["usage", "version", "versions"]
            .iter()
            .any(|key| self.setting(key) == NpmSetting::Proven)
    }
    pub(in crate::models) fn report_unresolved(
        &self,
        builder: &mut PlanBuilder,
        node: ProvenanceRef,
    ) {
        if self.unresolved {
            unrecognized_npm_options(builder, node);
        }
    }
    /// Whether npm runs the command from workspace directories.
    pub(in crate::models) fn selects_workspaces(&self) -> bool {
        self.names("workspace") || self.booleans.get("workspaces") == Some(&true)
    }
    pub(in crate::models) fn workspace_filters(&self) -> &[Word] {
        &self.workspaces
    }
    pub(in crate::models) fn global(&self) -> bool {
        self.setting("global") == NpmSetting::Proven || self.text("location") == Some("global")
    }
    /// Whether the words npm was given request global mode. An unread word
    /// can change what npm does, but does not erase a stated global request.
    pub(in crate::models) fn requests_global(&self, ctx: &InvocationCtx) -> bool {
        self.text("location") == Some("global")
            || self
                .booleans
                .get("global")
                .copied()
                .unwrap_or_else(|| npm_environment_setting(ctx, "global") == NpmSetting::Proven)
    }
    pub(in crate::models) fn rejects_workspaces(&self) -> bool {
        self.selects_workspaces()
            && (self.global() || self.setting("workspaces") == NpmSetting::False)
    }
    /// Whether a global install, `--location=global`, or a literal prefix
    /// naming another directory moves the package away from the current
    /// one. A symbolic or missing value leaves the package here.
    pub(in crate::models) fn relocated(&self, ctx: &InvocationCtx) -> bool {
        self.booleans.get("global") == Some(&true)
            || self.text("location") == Some("global")
            || self
                .text("prefix")
                .is_some_and(|prefix| !npm_prefix_is_cwd(ctx, prefix))
    }
    /// Whether every setting the command line makes is one of `keys`, each
    /// in an exact spelling.
    pub(in crate::models) fn sets_only(&self, keys: &[&str]) -> bool {
        !self.unresolved
            && !self.symbolic
            && self.booleans.is_empty()
            && self.maybe_values.is_empty()
            && self
                .values
                .keys()
                .chain(&self.named)
                .all(|key| keys.contains(&key.as_str()))
    }
    /// Whether the command line names the value key `key`.
    pub(in crate::models) fn names(&self, key: &str) -> bool {
        self.named.contains(key)
    }
    pub(in crate::models) fn selects_script_shell(&self) -> bool {
        self.names("script-shell") && self.text("script-shell") != Some("")
    }
    pub(in crate::models) fn value(&self, key: &str) -> Option<&Word> {
        self.values.get(key)
    }
    /// Whether npm may not read the operand at `index` as an operand.
    pub(in crate::models) fn maybe_value(&self, index: usize) -> bool {
        self.maybe_values.contains(&index)
    }
    /// The first word among the operands from `from` that npm may read as
    /// the next operand and that is one of `names`: the first operand, or a
    /// later one while each before it may be an option's value.
    pub(in crate::models) fn select<'a>(
        &self,
        ctx: &'a InvocationCtx,
        from: usize,
        names: &[&str],
    ) -> Option<(usize, &'a str)> {
        for &index in self.operands.iter().filter(|index| **index >= from) {
            if let Some(word) = ctx.argv[index].as_literal()
                && names.contains(&word)
            {
                return Some((index, word));
            }
            if !self.maybe_value(index) {
                break;
            }
        }
        None
    }
}

fn npm_separator(word: &str) -> bool {
    word.len() >= 2 && word.bytes().all(|byte| byte == b'-')
}

/// Read npm options from `start`, retaining operands that may be option values.
pub(in crate::models) fn npm_options(ctx: &InvocationCtx, start: usize) -> NpmOptions {
    read_npm_options(ctx.argv, start, false)
}

/// npx passes npm exec the options preceding the command and inserts an
/// option terminator before any implicit command tail.
pub(in crate::models) fn npx_options(argv: &[Word]) -> NpmOptions {
    read_npm_options(argv, 1, true)
}

fn read_npm_options(argv: &[Word], start: usize, npx: bool) -> NpmOptions {
    let mut out = NpmOptions::default();
    let mut index = start;
    let mut positional = false;
    // The last word was an unresolved option without an attached value.
    let mut pending = false;
    while index < argv.len() {
        let option_index = index;
        let word = &argv[index];
        index += 1;
        let after_unresolved = std::mem::take(&mut pending);
        if positional || !word.literal_prefix().starts_with('-') || word.as_literal() == Some("-") {
            if npx {
                out.operands.extend(option_index..argv.len());
                break;
            }
            let symbolic = !positional && word.as_literal().is_none();
            out.symbolic |= symbolic;
            if after_unresolved || symbolic {
                out.maybe_values.insert(index - 1);
            }
            out.operands.push(index - 1);
            continue;
        }
        if word.as_literal().is_some_and(npm_separator) {
            if npx {
                out.separator = Some(option_index);
            }
            positional = true;
            continue;
        }
        let (flag, attached) = match word.split_assignment() {
            Some((key, value)) => (key, Some(value)),
            None => match word.as_literal() {
                Some(flag) => (flag, None),
                None => {
                    out.unresolved = true;
                    out.symbolic = true;
                    pending = true;
                    if npx {
                        out.unresolved_flags.push((option_index, word.render_raw()));
                    }
                    continue;
                }
            },
        };
        let bare = flag.trim_start_matches('-');
        let shorthand = NPM_SHORTHANDS
            .iter()
            .find(|(short, _)| *short == bare && !npm_key(bare));
        // nopt splits a word of single-letter shorthands such as `-fs`. Only
        // the neutral force and log-level letters are read here.
        if shorthand.is_none()
            && attached.is_none()
            && !flag.starts_with("--")
            && bare.len() > 1
            && bare.bytes().all(|letter| b"fsqd".contains(&letter))
        {
            for letter in bare.bytes() {
                if letter == b'f' {
                    out.booleans.insert("force".into(), true);
                    out.boolean_positions.insert("force".into(), option_index);
                } else {
                    let level = match letter {
                        b's' => "silent",
                        b'q' => "warn",
                        _ => "info",
                    };
                    out.values.insert("loglevel".into(), Word::literal(level));
                }
            }
            continue;
        }
        let (key, value) = match shorthand {
            _ if npx && bare == "p" => ("package", attached),
            _ if npx && bare == "shell" => ("script-shell", attached),
            Some((_, [key, value])) if attached.is_none() => {
                (&key[2..], Some(Word::literal(*value)))
            }
            Some((_, [key])) => (&key[2..], attached),
            Some(_) => ("", None),
            None => match flag.strip_prefix("--") {
                Some(key) => (key, attached),
                None => ("", None),
            },
        };
        let boolean = key.strip_prefix("no-").unwrap_or(key);
        if boolean == "workspaces"
            && value
                .as_ref()
                .or_else(|| {
                    if npx && key == boolean {
                        None
                    } else {
                        argv.get(index)
                    }
                })
                .and_then(Word::as_literal)
                == Some("null")
        {
            index += usize::from(value.is_none());
            out.booleans.remove(boolean);
            out.boolean_positions.remove(boolean);
            continue;
        }
        if matches!(boolean, "global" | "ignore-scripts" | "workspaces")
            && let Some(operand) = value.as_ref()
            && operand.as_literal().is_some_and(|text| {
                !matches!(text, "true" | "false")
                    && (!text.starts_with('-') || text == "-" || npm_separator(text))
            })
        {
            out.boolean_operands
                .insert(option_index, (flag.to_owned(), operand.clone()));
            continue;
        }
        if key == "no-script-shell" {
            match value
                .as_ref()
                .or_else(|| argv.get(index))
                .and_then(Word::as_literal)
            {
                Some("false") => {
                    index += usize::from(value.is_none());
                    out.named.remove("script-shell");
                    out.values.remove("script-shell");
                    continue;
                }
                Some("true") => index += usize::from(value.is_none()),
                _ if value.is_none() => {}
                _ => {
                    out.unresolved = true;
                    out.unresolved_flags.push((option_index, flag.to_owned()));
                    continue;
                }
            }
            out.named.insert("script-shell".into());
            out.values.insert("script-shell".into(), Word::literal(""));
            continue;
        }
        let negated = key
            .strip_prefix("no-")
            .filter(|key| NPM_BOOLEAN_KEYS.contains(key));
        if let Some(key) = negated {
            let given = value.as_ref().or_else(|| argv.get(index));
            let setting = match given.and_then(Word::as_literal) {
                Some(given @ ("true" | "false"))
                    if value.is_none()
                        || matches!(key, "global" | "ignore-scripts" | "workspaces") =>
                {
                    index += usize::from(value.is_none());
                    given == "false"
                }
                _ if value.is_some() => {
                    out.unresolved = true;
                    out.unresolved_flags.push((option_index, flag.to_owned()));
                    continue;
                }
                _ => false,
            };
            out.booleans.insert(key.into(), setting);
            out.boolean_positions.insert(key.into(), option_index);
            continue;
        }
        if NPM_VALUE_KEYS.contains(&key) {
            out.named.insert(key.into());
            let value = match value {
                Some(value) => Some(value),
                None => match argv.get(index) {
                    Some(next) if !next.as_literal().is_some_and(npm_separator) => {
                        index += 1;
                        Some(next.clone())
                    }
                    _ => None,
                },
            };
            // These path and repeatable string types take option-like words
            // as their values too. A nullable script shell takes `false`
            // as an unset shell (nopt's boolean branch), as it does `null`.
            let selector = matches!(key, "prefix" | "script-shell" | "workspace");
            match value {
                Some(value)
                    if selector || value.as_literal().is_none_or(|text| !text.starts_with('-')) =>
                {
                    let value = match value.as_literal().filter(|_| selector) {
                        Some(text) => Word::literal(text.trim()),
                        None => value,
                    };
                    if key == "workspace" {
                        out.workspaces.push(value);
                    } else {
                        if key == "package" {
                            out.packages.push((option_index, index - 1, value.clone()));
                        } else if key == "call" {
                            out.call = Some((option_index, index - 1, value.clone()));
                        } else if npx && key == "registry" {
                            out.registry_position = Some((option_index, index - 1));
                        }
                        let value = if key == "script-shell"
                            && matches!(value.as_literal(), Some("false" | "null"))
                        {
                            Word::literal("")
                        } else {
                            value
                        };
                        out.values.insert(key.into(), value);
                    }
                }
                _ => {
                    out.unresolved = true;
                    out.unresolved_flags.push((option_index, flag.to_owned()));
                }
            }
            continue;
        }
        // `browser` also takes any string, so a bare one may take the next
        // word; `color` takes only `always` besides a boolean.
        if NPM_BOOLEAN_KEYS.contains(&key) && !(value.is_none() && key == "browser") {
            let setting = match value.as_ref().map(Word::as_literal) {
                // npx inserts its terminator before a bare word after a switch.
                None if npx => Some(true),
                None => match argv.get(index).and_then(Word::as_literal) {
                    Some(given @ ("true" | "false")) => {
                        index += 1;
                        Some(given == "true")
                    }
                    Some("always") if key == "color" => {
                        index += 1;
                        Some(true)
                    }
                    _ => Some(true),
                },
                Some(Some("true")) => Some(true),
                Some(Some("false")) => Some(false),
                Some(Some("always")) if key == "color" => Some(true),
                Some(_) => None,
            };
            match setting {
                Some(setting) => {
                    out.booleans.insert(key.into(), setting);
                    out.boolean_positions.insert(key.into(), option_index);
                }
                None => {
                    out.unresolved = true;
                    out.unresolved_flags.push((option_index, flag.to_owned()));
                }
            }
            continue;
        }
        out.unresolved = true;
        out.unresolved_flags.push((option_index, flag.to_owned()));
        if value.is_none() {
            if matches!(
                argv.get(index).and_then(Word::as_literal),
                Some("true" | "false")
            ) {
                index += 1;
            } else {
                pending = true;
            }
        }
    }
    out
}

/// Marks an npm request kept behind an option word this reading does not
/// understand, which may change its package, destination or suppression.
pub(super) fn unrecognized_npm_options(builder: &mut PlanBuilder, node: ProvenanceRef) {
    artifact_boundary(
        builder,
        node,
        &["artifact", "network", "filesystem", "process"],
        BoundaryReason::UNRECOGNIZED_ARGUMENTS,
        "npm options this reading does not understand may change the request",
    );
}

/// Compare npm's literal `prefix` with the runtime cwd using path components.
pub(in crate::models) fn npm_prefix_is_cwd(ctx: &InvocationCtx, prefix: &str) -> bool {
    fn components(path: &str) -> Vec<&str> {
        path.split('/').filter(|part| !part.is_empty()).collect()
    }
    let Some(cwd) = ctx.runtime_cwd else {
        return prefix.split('/').all(|part| part.is_empty() || part == ".");
    };
    let mut parts = if prefix.starts_with('/') {
        Vec::new()
    } else {
        components(cwd)
    };
    for part in prefix.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    parts == components(cwd)
}

/// An npm boolean configuration key set in the environment. npm reads every
/// nonempty `npm_config_*` variable, its prefix matched case-insensitively
/// and the rest lowercased with `_` after the first character read as `-`.
/// Only a value of exactly `true` or `1` proves it true, and exactly `false`
/// or `0` false; variables that disagree leave it unproven.
pub(in crate::models) fn npm_environment_setting(ctx: &InvocationCtx, key: &str) -> NpmSetting {
    let mut found = NpmSetting::Unset;
    for name in ctx.nest.environment_names() {
        let Some(rest) = name
            .get(..11)
            .filter(|prefix| prefix.eq_ignore_ascii_case("npm_config_"))
            .and_then(|_| name.get(11..))
        else {
            continue;
        };
        let normalized = rest
            .char_indices()
            .map(|(at, c)| if at > 0 && c == '_' { '-' } else { c })
            .collect::<String>()
            .to_lowercase();
        if rest.starts_with("//") || normalized != key {
            continue;
        }
        let setting = match ctx.environment_value(&name) {
            Some(ResourceExpr::Literal { value }) => match value.as_str() {
                "" => continue,
                "true" | "1" => NpmSetting::Proven,
                "false" | "0" => NpmSetting::False,
                _ => NpmSetting::Unproven,
            },
            _ => NpmSetting::Unproven,
        };
        found = match found {
            NpmSetting::Unset => setting,
            previous if previous == setting => setting,
            _ => NpmSetting::Unproven,
        };
    }
    found
}
