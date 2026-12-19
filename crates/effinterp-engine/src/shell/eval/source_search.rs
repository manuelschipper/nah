//! Source search: which file `source NAME` or `. NAME` reads for a NAME
//! without a slash. Each shell looks in its own order (`SourceSearchOrder`):
//! bash outside POSIX mode searches PATH and then the cwd (`sourcepath` on),
//! bash in POSIX mode and dash search PATH alone, bash with `sourcepath` off
//! reads the cwd file, zsh's `.` searches `$path` alone and zsh's `source`
//! tries the cwd first. Which of bash's orders applies follows the states
//! the script's options may leave (`BashSourceSearch`). A shell Nah cannot
//! name keeps the reading of every shell it may be, so the bash reading of
//! `. run.sh` reads `./run.sh` even though zsh's would not.

use std::collections::HashMap;

use effinterp_proto::ProvenanceRef;

use crate::builder::{PlanBuilder, ScriptInterpreter};
use crate::shell::Converted;
use crate::shell::Shell;
use crate::shell::lex::ShellSpan;
use crate::shell::shell_env::ShellEnv;

/// The order in which one shell looks for a sourced NAME without a slash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SourceSearchOrder {
    /// PATH, then the cwd: bash outside POSIX mode, `sourcepath` on.
    PathThenCwd,
    /// The cwd, then PATH: zsh's `source`.
    CwdThenPath,
    /// PATH alone: zsh's `.`, dash, and bash in POSIX mode.
    PathOnly,
    /// The cwd file alone: bash with `sourcepath` off, in or out of POSIX
    /// mode.
    CwdOnly,
}

impl SourceSearchOrder {
    /// The orders of every shell the script's interpreter may be.
    /// `source_builtin` is the `source` spelling rather than `.`, and `bash`
    /// the states bash's search may be in.
    fn of_interpreter(
        interpreter: ScriptInterpreter<'_>,
        source_builtin: bool,
        bash: BashSourceSearch,
    ) -> Vec<SourceSearchOrder> {
        use SourceSearchOrder::*;
        let zsh = if source_builtin {
            CwdThenPath
        } else {
            PathOnly
        };
        match interpreter {
            ScriptInterpreter::Root | ScriptInterpreter::Program("bash") => bash.orders(),
            ScriptInterpreter::Program("zsh") => vec![zsh],
            // A runtime's shell Nah cannot name, or a script with no evidence
            // of its interpreter: bash's reading and zsh's both stand.
            ScriptInterpreter::Unresolved | ScriptInterpreter::Unknown => {
                let mut orders = bash.orders();
                if !orders.contains(&zsh) {
                    orders.push(zsh);
                }
                orders
            }
            // `sh`, dash, ksh and other POSIX shells.
            ScriptInterpreter::Program(_) => vec![PathOnly],
        }
    }
}

/// The states bash's `source NAME` search may be in: each combination of
/// POSIX mode and `sourcepath` the script's options may leave, one bit each.
/// Bash starts outside POSIX mode with `sourcepath` on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::shell) struct BashSourceSearch(u8);

/// One of the settings that decide bash's source search.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::shell) enum BashSourceSetting {
    /// POSIX mode: `set -o posix`, `--posix`, `posix` in `SHELLOPTS`.
    Posix,
    /// `shopt sourcepath`.
    Sourcepath,
}

impl Default for BashSourceSearch {
    fn default() -> Self {
        Self(Self::bit(false, true))
    }
}

impl BashSourceSearch {
    const fn bit(posix: bool, sourcepath: bool) -> u8 {
        1 << ((posix as u8) << 1 | sourcepath as u8)
    }

    fn states(self) -> impl Iterator<Item = (bool, bool)> {
        [(false, true), (false, false), (true, true), (true, false)]
            .into_iter()
            .filter(move |(posix, sourcepath)| self.0 & Self::bit(*posix, *sourcepath) != 0)
    }

    /// Apply `shopt -s|-u OPTION` (`enable`; `None` when the flag is not
    /// read) to `sourcepath`. An option word Nah cannot read may name it.
    /// Kept out of line and taking the word as the dispatcher holds it: the
    /// builtin dispatcher is on every nested walk's stack.
    #[inline(never)]
    pub(in crate::shell) fn note_shopt(
        &mut self,
        option: &Converted,
        enable: Option<bool>,
        conditional: bool,
    ) {
        match option.word.as_literal() {
            Some("sourcepath") => self.assign(BashSourceSetting::Sourcepath, enable, conditional),
            None => self.assign(BashSourceSetting::Sourcepath, enable, true),
            Some(_) => {}
        }
    }

    /// Apply `set -o NAME` (`on`) or `set +o NAME` to POSIX mode, `name`
    /// being the word after `-o`. A word Nah cannot read may name `posix`.
    /// Kept out of line, as `note_shopt`.
    #[inline(never)]
    pub(in crate::shell) fn note_set_option(
        &mut self,
        name: Option<&Converted>,
        on: bool,
        conditional: bool,
    ) {
        match name.map(|name| name.word.as_literal()) {
            Some(Some("posix")) => self.assign(BashSourceSetting::Posix, Some(on), conditional),
            Some(None) => self.assign(BashSourceSetting::Posix, Some(on), true),
            _ => {}
        }
    }

    /// Set `setting` to `value` in every state: `None` is a value Nah cannot
    /// read, either one. `keep_earlier` keeps the states before it too, for
    /// a change that runs on some paths only or may name another option.
    pub(in crate::shell) fn assign(
        &mut self,
        setting: BashSourceSetting,
        value: Option<bool>,
        keep_earlier: bool,
    ) {
        let values: &[bool] = match value {
            Some(true) => &[true],
            Some(false) => &[false],
            None => &[false, true],
        };
        let mut next = if keep_earlier { self.0 } else { 0 };
        for (posix, sourcepath) in self.states() {
            for &value in values {
                next |= match setting {
                    BashSourceSetting::Posix => Self::bit(value, sourcepath),
                    BashSourceSetting::Sourcepath => Self::bit(posix, value),
                };
            }
        }
        self.0 = next;
    }

    /// Bash's order in each state: with `sourcepath` off the cwd file, in
    /// POSIX mode PATH alone, otherwise PATH and then the cwd.
    fn orders(self) -> Vec<SourceSearchOrder> {
        let mut orders = Vec::new();
        for (posix, sourcepath) in self.states() {
            let order = match (posix, sourcepath) {
                (_, false) => SourceSearchOrder::CwdOnly,
                (true, true) => SourceSearchOrder::PathOnly,
                (false, true) => SourceSearchOrder::PathThenCwd,
            };
            if !orders.contains(&order) {
                orders.push(order);
            }
        }
        orders
    }
}

/// What the source search may select, over every reading it keeps.
pub(super) struct SourceSearch {
    /// Each file some reading reads, in the order first found.
    pub(super) files: Vec<String>,
    /// Some reading finds no file, so the source may read nothing.
    pub(super) may_find_nothing: bool,
    /// Some reading meets a PATH entry or value the walk cannot read: it may
    /// take a file there before any listed in `files`. The doubt stays a
    /// gap; it never excuses the files that remain possible.
    pub(super) search_unread: bool,
}

impl SourceSearch {
    /// Whether some reading may read none of `files`, so following any one
    /// of them is conditional.
    pub(super) fn may_skip_files(&self) -> bool {
        self.may_find_nothing || self.search_unread
    }
}

/// One PATH value a source search may walk.
enum SearchPath {
    Entries(Vec<String>),
    /// The script may have set a value the walk cannot spell, or the host
    /// has not reported it to a launched script.
    Unread,
}

/// Whether the host shows a file at a candidate path.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SourceCandidate {
    File,
    Missing,
    /// An earlier write of the plan reaches the path.
    Written,
    /// The host does not answer, or shows something other than a file.
    Unknown,
}

impl Shell<'_> {
    /// Search for the sourced NAME `spec` (no slash) in the order of every
    /// shell the interpreter may be. `cwd_path` is NAME in the cwd, `None`
    /// when the cwd is unknown.
    pub(super) fn searched_source(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        source_builtin: bool,
        spec: &str,
        cwd_path: Option<&str>,
        span: ShellSpan,
    ) -> SourceSearch {
        let node = self.span_node(builder, span);
        // Assigning POSIXLY_CORRECT turns bash's POSIX mode on.
        let mut bash = env.bash_source_search;
        if env
            .vars
            .get("POSIXLY_CORRECT")
            .is_some_and(|entry| entry.script_set || entry.script_may_set)
        {
            bash.assign(BashSourceSetting::Posix, Some(true), true);
        }
        let orders =
            SourceSearchOrder::of_interpreter(builder.script_interpreter(), source_builtin, bash);
        let search_paths = if orders
            .iter()
            .any(|order| *order != SourceSearchOrder::CwdOnly)
        {
            self.source_search_paths(builder, env, span)
        } else {
            Vec::new()
        };
        let mut search = SourceSearch {
            files: Vec::new(),
            may_find_nothing: false,
            search_unread: false,
        };
        let mut observed = HashMap::new();
        // Each order is walked once per PATH value the search may meet; the
        // cwd alone needs no PATH.
        let readings = orders.iter().copied().flat_map(|order| {
            let paths: Vec<Option<&SearchPath>> = if order == SourceSearchOrder::CwdOnly {
                vec![None]
            } else {
                search_paths.iter().map(Some).collect()
            };
            paths.into_iter().map(move |path| (order, path))
        });
        for (order, search_path) in readings {
            // The reading takes a file the host shows (`found`), or may read
            // one it cannot rule out and look on (`possible`): a file read
            // if present is read, so only a reading with neither finds
            // nothing.
            let mut found = false;
            let mut possible = false;
            if matches!(
                order,
                SourceSearchOrder::CwdThenPath | SourceSearchOrder::CwdOnly
            ) {
                let last = order == SourceSearchOrder::CwdOnly;
                self.look_in_cwd(builder, &mut observed, &mut search, cwd_path, last, node)
                    .record(&mut found, &mut possible);
            }
            if !found && order != SourceSearchOrder::CwdOnly {
                match search_path {
                    Some(SearchPath::Entries(entries)) => {
                        for entry in entries {
                            let entry = if entry.is_empty() { "." } else { entry };
                            let Some(candidate) = crate::paths::join_file(
                                env.cwd.as_deref(),
                                &format!("{}/{spec}", entry.trim_end_matches('/')),
                            )
                            .filter(|path| path.starts_with('/')) else {
                                search.search_unread = true;
                                continue;
                            };
                            match observe_candidate(self, builder, &mut observed, &candidate, node)
                            {
                                SourceCandidate::File => {
                                    push_file(&mut search, &candidate);
                                    found = true;
                                    break;
                                }
                                SourceCandidate::Missing => {}
                                SourceCandidate::Written => {
                                    push_file(&mut search, &candidate);
                                    possible = true;
                                }
                                SourceCandidate::Unknown => search.search_unread = true,
                            }
                        }
                    }
                    Some(SearchPath::Unread) => search.search_unread = true,
                    None => {}
                }
            }
            if !found && order == SourceSearchOrder::PathThenCwd {
                self.look_in_cwd(builder, &mut observed, &mut search, cwd_path, true, node)
                    .record(&mut found, &mut possible);
            }
            search.may_find_nothing |= !found && !possible;
        }
        search
    }

    /// Look for NAME in the cwd. The last place a reading looks is read
    /// whether or not the host shows the file there; elsewhere the reading
    /// reads the cwd file if the host shows it, and one the host cannot rule
    /// out is read if present, the reading looking on otherwise.
    fn look_in_cwd(
        &self,
        builder: &mut PlanBuilder,
        observed: &mut HashMap<String, SourceCandidate>,
        search: &mut SourceSearch,
        cwd_path: Option<&str>,
        last: bool,
        node: ProvenanceRef,
    ) -> CwdLook {
        let Some(path) = cwd_path else {
            search.search_unread = true;
            return CwdLook::Unnamed;
        };
        let candidate = if last {
            SourceCandidate::File
        } else {
            observe_candidate(self, builder, observed, path, node)
        };
        match candidate {
            SourceCandidate::Missing => CwdLook::Missing,
            SourceCandidate::File => {
                push_file(search, path);
                CwdLook::Found
            }
            SourceCandidate::Written | SourceCandidate::Unknown => {
                push_file(search, path);
                CwdLook::Possible
            }
        }
    }

    /// Each PATH value a source search may walk. Reading PATH also asks the
    /// host for its value.
    fn source_search_paths(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        span: ShellSpan,
    ) -> Vec<SearchPath> {
        self.record_environment_read(builder, env, "PATH", span);
        let entries =
            |value: &str| SearchPath::Entries(value.split(':').map(str::to_string).collect());
        match env.vars.get("PATH") {
            // A literal the script assigned or the host reported, or one a
            // write that certainly ran before this source left
            // (`cd DIR && PATH=/x && . f`, `cond && PATH=/x . f`).
            Some(entry)
                if entry.value.is_some() && (entry.script_set || !entry.script_may_set)
                    || entry.value.is_none()
                        && entry
                            .literal_in_condition(builder, &env.chain_held)
                            .is_some() =>
            {
                vec![entries(
                    entry
                        .value
                        .as_deref()
                        .or_else(|| entry.literal_in_condition(builder, &env.chain_held))
                        .unwrap_or_default(),
                )]
            }
            // A write that ran on some paths only: its literal, and the
            // value PATH held before it, which the walk does not keep.
            Some(entry) if entry.conditional_literal.is_some() => vec![
                entries(entry.conditional_literal.as_deref().unwrap_or_default()),
                SearchPath::Unread,
            ],
            Some(entry) if entry.script_set || entry.script_may_set => vec![SearchPath::Unread],
            // A PATH the host has not reported leaves a launched script's
            // search open. The call's own command takes it to hold no such
            // file, as its command search does.
            _ if env.source_uses_runtime_cwd => vec![SearchPath::Unread],
            _ => vec![SearchPath::Entries(Vec::new())],
        }
    }

    /// Whether the host shows a file at `path` that a source search takes.
    fn observe_source_candidate(
        &self,
        builder: &mut PlanBuilder,
        path: &str,
        node: ProvenanceRef,
    ) -> SourceCandidate {
        use effinterp_proto::{Fact, ObservationOutcome, ObservationQuery, PathKind};
        if !path.starts_with('/') || !builder.is_host_realm() {
            return SourceCandidate::Unknown;
        }
        if builder.created_source_alternatives(path).is_some() {
            return SourceCandidate::Written;
        }
        if !matches!(
            builder.written_source(path, |resource, path| {
                self.nest.source_mutation_may_alias(resource, path)
            }),
            crate::builder::WrittenSource::Host
        ) {
            return SourceCandidate::Written;
        }
        if builder.budget().observations.is_none() {
            return SourceCandidate::Unknown;
        }
        let outcome = builder.budget().observe_path(path);
        let ObservationOutcome::Path(fact) = &outcome else {
            return SourceCandidate::Unknown;
        };
        let candidate = match (fact.kind, &fact.followed) {
            (PathKind::File, _) => SourceCandidate::File,
            (PathKind::Missing, _) => SourceCandidate::Missing,
            (PathKind::Symlink, Fact::Known(target)) => match target.kind {
                Fact::Known(PathKind::File) => SourceCandidate::File,
                Fact::Known(PathKind::Missing) => SourceCandidate::Missing,
                _ => return SourceCandidate::Unknown,
            },
            _ => return SourceCandidate::Unknown,
        };
        // The plan records the host fact the selection rests on.
        builder.node(
            effinterp_proto::ProvenanceKind::HostObservation {
                query: ObservationQuery::Path {
                    path: path.to_string(),
                },
                outcome,
            },
            &[node],
        );
        candidate
    }
}

/// What looking for NAME in the cwd established.
enum CwdLook {
    Found,
    Possible,
    Missing,
    /// The cwd is unknown, so its file cannot be named.
    Unnamed,
}

impl CwdLook {
    fn record(self, found: &mut bool, possible: &mut bool) {
        match self {
            CwdLook::Found => *found = true,
            CwdLook::Possible => *possible = true,
            CwdLook::Missing | CwdLook::Unnamed => {}
        }
    }
}

/// The host's answer for `path`, asked once per search.
fn observe_candidate(
    shell: &Shell<'_>,
    builder: &mut PlanBuilder,
    observed: &mut HashMap<String, SourceCandidate>,
    path: &str,
    node: ProvenanceRef,
) -> SourceCandidate {
    if let Some(candidate) = observed.get(path) {
        return *candidate;
    }
    let candidate = shell.observe_source_candidate(builder, path, node);
    observed.insert(path.to_string(), candidate);
    candidate
}

fn push_file(search: &mut SourceSearch, path: &str) {
    if !search.files.iter().any(|file| file == path) {
        search.files.push(path.to_string());
    }
}
