// Bounded host source observations demanded by the engine.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Mutex;

use effinterp_engine::{
    AnalysisLimits, InvocationDeadline, SourceNamespace, SourcePurpose, SourceRefusal,
    SourceRequest, SourceResolver, SourceResponse, UnavailableReason,
};
use effinterp_proto::{
    ResourceExpr, ResourceIdentity, ResourcePattern, native_extension_candidate,
};
use nah_observe::{
    SourceAdmission, SourceFileUnavailable, native_extension_candidates_absent,
    observe_source_directory, observe_source_file, source_mutation_disjoint,
    source_repository_root,
};
use nah_proto::ctx::{AbsolutePath, Platform};
use nah_proto::labels::{
    join_lexical_path,
    lexical_path::{PathIdentity, fold_path_spelling},
    lexically_contains,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

/// Stable limit name for a refusal caused by the invocation deadline rather
/// than by the source itself. Expiry is not a policy violation.
pub(crate) const SOURCE_DEADLINE_LIMIT: &str = "invocation_deadline";

/// Stable limit name for a directory too wide to answer within the bound one
/// listing observes.
const SOURCE_ENTRIES_LIMIT: &str = "max_directory_entries";

/// One source file the engine demanded while analyzing this invocation.
///
/// A content identity describes exactly the bytes observed at read time. It is
/// not a promise that an unmediated runtime will execute identical bytes later.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "outcome", rename_all = "kebab-case")]
pub enum SourceObservation {
    Observed {
        /// Path as the engine demanded it, in its own path namespace.
        demanded: String,
        /// Canonical host identity the bytes were read from.
        path: String,
        /// Hex SHA-256 of exactly the bytes served for `demanded`.
        content_identity: String,
        bytes: u64,
    },
    /// The entry names of one directory, demanded to complete a source closure.
    Listed {
        /// Path as the engine demanded siblings for, in its own path namespace.
        demanded: String,
        /// Canonical host identity of the directory that was listed.
        path: String,
        /// Hex SHA-256 of exactly the entry identities served for `demanded`.
        content_identity: String,
        entries: u64,
    },
    Unavailable {
        demanded: String,
        /// Stable snake-case reason, shared with the engine's boundary evidence.
        reason: &'static str,
    },
}

impl SourceObservation {
    /// Canonical host path whose current bytes were served, when any were. A
    /// listing serves entry names, not bytes, so it names no observed source.
    pub fn observed_path(&self) -> Option<&str> {
        match self {
            Self::Observed { path, .. } => Some(path),
            Self::Listed { .. } | Self::Unavailable { .. } => None,
        }
    }
}

/// The source provider one analysis uses: the resolver the engine calls back
/// into, plus the observation manifest the resulting plan carries.
///
/// `plan_evidence` builds a host provider when the caller supplies none, so a
/// replay can substitute declared bytes for the analysing host's disk without
/// production ever choosing a different provider.
pub trait SourceProvider: SourceResolver {
    /// Every demanded source in demand order, with its identity or its reason.
    fn observations(&self) -> Vec<SourceObservation>;
}

/// Where a demand's file may live: the script an interpreter launch runs, and
/// the file a command named by its own path runs, are served wherever they
/// live. Other sources stay within the admitted root except named runtime
/// records; direct inputs can also be the session home's hook configurations
/// an edit reconstructs.
fn admission(purpose: SourcePurpose, home: &AbsolutePath) -> SourceAdmission {
    match purpose {
        SourcePurpose::LaunchedScript | SourcePurpose::LaunchedExecutable => {
            SourceAdmission::LaunchedScript
        }
        SourcePurpose::InvocationInput => SourceAdmission::InvocationInput { home: home.clone() },
        _ => SourceAdmission::WithinRoot,
    }
}

/// Bound the extra source demands made while judging content copied into a
/// configuration or startup file. These are ordinary invocation inputs,
/// never launched scripts. Unsupported: content of a missing, oversized,
/// non-regular, or inadmissible copy source. Its transfer is still judged
/// on the effects it states, without inferring commands from unknown bytes.
pub(crate) struct CopiedSourceObservations<'a> {
    pub(crate) sources: &'a dyn SourceProvider,
    limits: &'a AnalysisLimits,
    paths: BTreeSet<String>,
}

impl<'a> CopiedSourceObservations<'a> {
    /// Use the invocation's existing source provider and analysis limits.
    pub(crate) fn new(sources: &'a dyn SourceProvider, limits: &'a AnalysisLimits) -> Self {
        Self {
            sources,
            limits,
            paths: BTreeSet::new(),
        }
    }

    /// Observe the transfer's original bytes only when it identifies a source.
    pub(crate) fn copied_content(&mut self, effect: &effinterp_proto::Effect) -> Option<String> {
        let path = crate::observation_request::copied_file_source(effect)?;
        if !self.paths.contains(path)
            && self.paths.len() as u64 >= self.limits.max_resolved_source_files
        {
            return None;
        }
        self.paths.insert(path.to_owned());
        let request = SourceRequest {
            path,
            namespace: SourceNamespace::Host,
            purpose: SourcePurpose::InvocationInput,
            requester_language: None,
        };
        if let Some(predicted) = self.sources.predicted_source(request) {
            return predicted.ok().and_then(|(content, _)| {
                (content.len() as u64 <= self.limits.max_source_bytes).then(|| content.to_owned())
            });
        }
        match self.sources.resolve(request) {
            SourceResponse::Source(bytes) if bytes.len() as u64 <= self.limits.max_source_bytes => {
                String::from_utf8(bytes).ok()
            }
            _ => None,
        }
    }
}

/// Serves demanded scripts and imports beneath the invocation's repository (or
/// cwd outside a repository), plus named runtime records, under one deadline.
/// The script a launch runs, by an interpreter or by its own path, is served
/// wherever it lives.
///
/// It reads each demanded path exactly once, executes nothing, fetches nothing,
/// crawls no unrelated file, and consults no repository index, snapshot, or
/// daemon. Source closure it cannot establish stays unavailable rather than
/// guessed.
pub(crate) struct HostSourceObservations {
    root: AbsolutePath,
    admitted_root: AbsolutePath,
    home: AbsolutePath,
    max_source_bytes: u64,
    deadline: InvocationDeadline,
    /// Memoized responses keyed by demanded path and its admission, so one
    /// observation reads one file once however often the engine demands it
    /// for the same purpose.
    served: Mutex<BTreeMap<(String, SourceAdmission), SourceResponse>>,
    /// Memoized sibling answers keyed by demanded path, so one observation
    /// lists one directory once.
    listed: Mutex<BTreeMap<String, Option<Vec<String>>>>,
    /// Memoized disjointness answers keyed by changed path, then source path:
    /// the engine asks again for every later read and every later change.
    disjoint: Mutex<BTreeMap<(String, String), bool>>,
    observations: Mutex<Vec<SourceObservation>>,
}

impl HostSourceObservations {
    pub(crate) fn new(
        root: AbsolutePath,
        home: AbsolutePath,
        max_source_bytes: u64,
        deadline: InvocationDeadline,
    ) -> Self {
        let repository = root.clone();
        let admitted_root = nah_observe::observe_within_deadline(deadline.wall_stop(), move || {
            source_repository_root(&repository)
        })
        .flatten()
        .unwrap_or_else(|| root.clone());
        Self {
            root,
            admitted_root,
            home,
            max_source_bytes,
            deadline,
            served: Mutex::new(BTreeMap::new()),
            listed: Mutex::new(BTreeMap::new()),
            disjoint: Mutex::new(BTreeMap::new()),
            observations: Mutex::new(Vec::new()),
        }
    }

    fn observe(&self, demanded: &str, admission: SourceAdmission) -> SourceResponse {
        let requested = Path::new(self.root.as_str()).join(demanded);
        let requested = requested.to_str().expect("source path is UTF-8").to_owned();
        let (root, max_source_bytes) = (self.admitted_root.clone(), self.max_source_bytes);
        let observed = nah_observe::observe_within_deadline(self.deadline.wall_stop(), move || {
            observe_source_file(&root, &requested, max_source_bytes, admission)
        });
        let Some(observed) = observed else {
            return self.refuse(
                demanded,
                SourceRefusal::Limit {
                    limit: SOURCE_DEADLINE_LIMIT,
                },
            );
        };
        match observed {
            Ok(observed) => {
                self.record(SourceObservation::Observed {
                    demanded: demanded.to_owned(),
                    path: observed.path.as_str().to_owned(),
                    content_identity: content_identity(&observed.bytes),
                    bytes: observed.bytes.len() as u64,
                });
                SourceResponse::Source(observed.bytes)
            }
            Err(unavailable) => self.refuse(demanded, source_refusal(unavailable)),
        }
    }

    /// List the directory holding `demanded`, under the admission rule its bytes
    /// obey. A directory outside the admitted root, an unreadable one, and one
    /// wider than the bound each stay unobserved rather than partly answered.
    fn list(&self, demanded: &str) -> Option<Vec<String>> {
        let Some(directory) = sibling_directory(demanded) else {
            // A relative spelling names the repository view Nah does not index.
            self.record_unavailable(demanded, UnavailableReason::NamespaceDenied.as_str());
            return None;
        };
        if self.deadline.expired() {
            self.record_unavailable(demanded, SOURCE_DEADLINE_LIMIT);
            return None;
        }
        let (root, listed) = (self.admitted_root.clone(), directory.clone());
        let entries = nah_observe::observe_within_deadline(self.deadline.wall_stop(), move || {
            observe_source_directory(&root, &listed)
        });
        let Some(entries) = entries else {
            self.record_unavailable(demanded, SOURCE_DEADLINE_LIMIT);
            return None;
        };
        match entries {
            Ok(entries) => {
                let entries = entries
                    .iter()
                    .map(|entry| entry.as_str().to_owned())
                    .collect::<Vec<_>>();
                self.record(SourceObservation::Listed {
                    demanded: demanded.to_owned(),
                    path: directory,
                    content_identity: entries_identity(&entries),
                    entries: entries.len() as u64,
                });
                Some(entries)
            }
            Err(unavailable) => {
                self.record_unavailable(demanded, listing_reason(unavailable));
                None
            }
        }
    }

    fn refuse(&self, demanded: &str, refusal: SourceRefusal) -> SourceResponse {
        self.record_unavailable(demanded, refusal_reason(refusal));
        SourceResponse::Refused(refusal)
    }

    fn record_unavailable(&self, demanded: &str, reason: &'static str) {
        self.record(SourceObservation::Unavailable {
            demanded: demanded.to_owned(),
            reason,
        });
    }

    fn record(&self, observation: SourceObservation) {
        self.observations
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(observation);
    }
}

impl SourceProvider for HostSourceObservations {
    fn observations(&self) -> Vec<SourceObservation> {
        self.observations
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }
}

impl SourceResolver for HostSourceObservations {
    fn source_project_root(&self) -> Option<&str> {
        Some(self.admitted_root.as_str())
    }

    fn resolve(&self, request: SourceRequest<'_>) -> SourceResponse {
        // Expiry stops further reads; already observed sources stay answerable.
        let mut served = self
            .served
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let key = (
            request.path.to_owned(),
            admission(request.purpose, &self.home),
        );
        if let Some(response) = served.get(&key) {
            return response.clone();
        }
        if self.deadline.expired() {
            self.record_unavailable(request.path, SOURCE_DEADLINE_LIMIT);
            return SourceResponse::Refused(SourceRefusal::Limit {
                limit: SOURCE_DEADLINE_LIMIT,
            });
        }
        let response = if request.namespace == SourceNamespace::Repository {
            // Nah observes a host filesystem; it indexes no repository view.
            self.refuse(
                request.path,
                SourceRefusal::Unavailable(UnavailableReason::NamespaceDenied),
            )
        } else {
            self.observe(request.path, key.1.clone())
        };
        served.insert(key, response.clone());
        response
    }

    /// Source bytes are already admitted for any file under the invocation cwd,
    /// so the names beside such a file are admitted too: one bounded listing of
    /// that one directory, names only, and nothing outside the admitted root.
    fn siblings(&self, path: &str) -> Option<Vec<String>> {
        let mut listed = self
            .listed
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(entries) = listed.get(path) {
            return entries.clone();
        }
        let entries = self.list(path);
        listed.insert(path.to_owned(), entries.clone());
        entries
    }

    /// An earlier change leaves a host source readable only when the host
    /// proves it cannot reach that file or a directory holding it.
    fn source_mutation_disjoint(
        &self,
        resource: &ResourceExpr,
        request: SourceRequest<'_>,
    ) -> bool {
        if request.namespace != SourceNamespace::Host || self.deadline.expired() {
            return false;
        }
        let Some(changed) = changed_paths(resource) else {
            return false;
        };
        let mut disjoint = self
            .disjoint
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        changed.into_iter().all(|written| {
            *disjoint
                .entry((written.to_owned(), request.path.to_owned()))
                .or_insert_with(|| {
                    let (root, written, source) = (
                        self.root.clone(),
                        written.to_owned(),
                        request.path.to_owned(),
                    );
                    nah_observe::observe_within_deadline(self.deadline.wall_stop(), move || {
                        source_mutation_disjoint(&root, &written, &source)
                    })
                    .unwrap_or(false)
                })
        })
    }

    fn python_native_candidates_absent(&self, request: SourceRequest<'_>) -> bool {
        if request.namespace != SourceNamespace::Host {
            return false;
        }
        let (root, requested) = (self.admitted_root.clone(), request.path.to_owned());
        nah_observe::observe_within_deadline(self.deadline.wall_stop(), move || {
            native_extension_candidates_absent(&root, &requested, native_extension_candidate)
        })
        .unwrap_or(false)
    }
}

/// What a caller declares about one path a source request may name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DeclaredSource {
    /// Exactly the bytes to serve for this path.
    Contents(Vec<u8>),
    /// The path exists and is readable as a file, but its bytes are not
    /// declared. Unproven bytes are not empty bytes, so nothing is served.
    Unreadable,
    /// The path exists and is not a regular file.
    NotAFile,
    /// The path is a regular file larger than the engine's source limit, so a
    /// host read would refuse it unread.
    TooLarge,
}

/// Serves the sources a caller declared, under the admission rule
/// `HostSourceObservations` applies and without touching a filesystem.
///
/// It exists so a replayed decision cannot reach the analysing host's disk: a
/// recorded fixture treats an undeclared path as missing. A stand-in host
/// ([Self::with_unobserved_undeclared_sources]) knows only what it declares.
/// A declared path outside the admitted work tree escapes it just as a real
/// path outside that root does.
pub struct DeclaredSourceObservations {
    root: AbsolutePath,
    platform: Platform,
    admitted_root: String,
    home: AbsolutePath,
    declared: BTreeMap<String, DeclaredSource>,
    /// A stand-in provides no evidence of absence for undeclared paths.
    undeclared_sources_unobserved: bool,
    /// Entry identities a caller declared for one directory, keyed by that
    /// directory's absolute path. A directory absent here was never listed, so
    /// its entries stay unobserved rather than empty.
    listings: BTreeMap<String, Vec<String>>,
    /// The identity each declared spelling reaches, every link on it
    /// followed. Windows keys fold case and use slash separators; POSIX
    /// keys keep their case. A declared world has no hard links.
    realpaths: BTreeMap<String, String>,
    /// Memoized responses keyed by demanded path and its admission, so one
    /// demand yields one observation however often the engine repeats it.
    served: Mutex<BTreeMap<(String, SourceAdmission), SourceResponse>>,
    /// Memoized sibling answers, for the same reason.
    listed: Mutex<BTreeMap<String, Option<Vec<String>>>>,
    observations: Mutex<Vec<SourceObservation>>,
    archive_snapshots: Option<Mutex<BTreeMap<String, Vec<u8>>>>,
    retained_pid_files: BTreeSet<String>,
}

impl DeclaredSourceObservations {
    /// Admit `declared` beneath `root`'s work tree, keyed by the absolute path a source
    /// request names. Direct hook inputs are also admitted at their exact
    /// canonical session-home locations. Answer sibling demands from `listings`,
    /// keyed by the absolute path of the directory whose entries they name. `realpaths`
    /// maps each absolute spelling the caller declared, existing or not, to
    /// the identity it reaches.
    pub fn new(
        platform: Platform,
        root: AbsolutePath,
        home: AbsolutePath,
        declared: BTreeMap<String, DeclaredSource>,
        listings: BTreeMap<String, Vec<String>>,
        realpaths: BTreeMap<String, String>,
    ) -> Self {
        // The fixture's platform selects the hook-name case rule; POSIX
        // declaration keys still identify the exact observed spellings.
        let key = |path: &str| declared_path_key(path, platform);
        let (declared, listings, realpaths) = if platform == Platform::Windows {
            (
                declared
                    .into_iter()
                    .map(|(path, source)| (key(&path), source))
                    .collect(),
                listings
                    .into_iter()
                    .map(|(path, entries)| (key(&path), entries))
                    .collect(),
                realpaths
                    .into_iter()
                    .map(|(path, real)| (key(&path), key(&real)))
                    .collect(),
            )
        } else {
            (declared, listings, realpaths)
        };
        let mut admitted_root = key(root.as_str());
        let root_key = key(root.as_str());
        let ancestors = if platform == Platform::Windows {
            windows_ancestors(&root_key).collect::<Vec<_>>()
        } else {
            Path::new(&root_key)
                .ancestors()
                .filter_map(Path::to_str)
                .collect()
        };
        for ancestor in ancestors {
            if declared
                .get(&key(&join_lexical_path(ancestor, ".git", platform)))
                .is_some_and(|entry| !matches!(entry, DeclaredSource::NotAFile))
            {
                break;
            }
            if declared.contains_key(&key(&join_lexical_path(ancestor, ".git/HEAD", platform))) {
                admitted_root = ancestor.to_owned();
                break;
            }
        }
        Self {
            root,
            platform,
            admitted_root,
            home,
            declared,
            undeclared_sources_unobserved: false,
            listings,
            realpaths,
            served: Mutex::new(BTreeMap::new()),
            listed: Mutex::new(BTreeMap::new()),
            observations: Mutex::new(Vec::new()),
            archive_snapshots: None,
            retained_pid_files: BTreeSet::new(),
        }
    }

    /// Treat undeclared sources and directory inventories as unobserved,
    /// not as proof of absence, for a stand-in host.
    pub fn with_unobserved_undeclared_sources(mut self) -> Self {
        self.undeclared_sources_unobserved = true;
        self
    }

    fn undeclared_source_reason(&self) -> UnavailableReason {
        if self.undeclared_sources_unobserved {
            UnavailableReason::Ambiguous
        } else {
            UnavailableReason::Missing
        }
    }

    pub fn with_retained_pid_files(mut self, files: impl Iterator<Item = String>) -> Self {
        self.retained_pid_files.extend(
            files
                .map(|path| declared_path_key(&path, self.platform))
                .filter(|path| declared_contains(&self.admitted_root, path, self.platform)),
        );
        self
    }

    pub fn with_archive_snapshots(mut self) -> Self {
        self.archive_snapshots = Some(Mutex::default());
        self
    }

    pub fn take_archive_snapshots(&self) -> BTreeMap<String, Vec<u8>> {
        self.archive_snapshots
            .as_ref()
            .map_or_else(BTreeMap::new, |snapshots| {
                std::mem::take(&mut *snapshots.lock().unwrap_or_else(|error| error.into_inner()))
            })
    }

    /// Resolve `demanded` the way a host read does: a relative path joins the
    /// root, an undeclared path follows the declared world's absence policy,
    /// and a declared path outside the admitted work tree escapes it unless it
    /// is a named runtime record, a direct hook configuration input, or a launched script.
    fn admit(
        &self,
        demanded: &str,
        admission: SourceAdmission,
    ) -> Result<(String, &DeclaredSource), UnavailableReason> {
        let path = self
            .resolve_spelling(demanded)
            .ok_or_else(|| self.undeclared_source_reason())?;
        let declared = self
            .declared
            .get(&path)
            .ok_or_else(|| self.undeclared_source_reason())?;
        let admitted = admission.admits_declared(
            &self.admitted_root,
            &path,
            self.identity(&path).as_deref(),
            self.identity(self.home.as_str()).as_deref(),
            self.platform,
        );
        if !admitted {
            return Err(UnavailableReason::Escapes);
        }
        Ok((path, declared))
    }

    /// Resolve a declaration in the replay's path syntax, not the current host's.
    fn resolve_spelling(&self, path: &str) -> Option<String> {
        if self.platform == Platform::Windows {
            let resolved = if windows_absolute(path) {
                path.to_owned()
            } else if path.starts_with(['/', '\\']) || path.as_bytes().get(1) == Some(&b':') {
                // A drive-relative or rooted-without-drive path needs the
                // runtime's drive state, which the declaration does not supply.
                return None;
            } else {
                join_lexical_path(self.root.as_str(), path, self.platform)
            };
            Some(declared_path_key(&resolved, self.platform))
        } else if path.starts_with('/') {
            Some(path.to_owned())
        } else {
            Some(join_lexical_path(self.root.as_str(), path, self.platform))
        }
    }

    /// The identity `path` reaches: that of its nearest declared spelling,
    /// with the names beneath it kept in a recorded fixture. A stand-in only
    /// knows the exact identities it declares, never the paths between them.
    fn identity(&self, path: &str) -> Option<String> {
        let path = self.resolve_spelling(path)?;
        if self.undeclared_sources_unobserved {
            // An undeclared descendant could traverse an unknown link.
            return self.realpaths.get(&path).cloned();
        }
        if self.platform == Platform::Windows {
            for ancestor in windows_ancestors(&path) {
                if let Some(real) = self.realpaths.get(ancestor) {
                    let rest = path.strip_prefix(ancestor)?.trim_start_matches('/');
                    if rest.split('/').any(|part| matches!(part, "." | "..")) {
                        return None;
                    }
                    return Some(if rest.is_empty() {
                        real.clone()
                    } else {
                        declared_path_key(
                            &join_lexical_path(real, rest, self.platform),
                            self.platform,
                        )
                    });
                }
            }
            return (!path.split('/').any(|part| part == "..")).then_some(path);
        }
        use std::path::Component;
        let path = Path::new(&path);
        for ancestor in path.ancestors() {
            if let Some(real) = ancestor
                .to_str()
                .and_then(|spelling| self.realpaths.get(spelling))
            {
                let rest = path.strip_prefix(ancestor).ok()?;
                if !rest
                    .components()
                    .all(|part| matches!(part, Component::Normal(_)))
                {
                    return None;
                }
                let rest = rest.to_str()?;
                return Some(if rest.is_empty() {
                    real.clone()
                } else {
                    join_lexical_path(real, rest, self.platform)
                });
            }
        }
        path.components()
            .all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
            .then(|| path.to_str().map(str::to_owned))
            .flatten()
    }

    fn serve(&self, demanded: &str, admission: SourceAdmission) -> SourceResponse {
        match self.admit(demanded, admission) {
            Ok((path, DeclaredSource::Contents(bytes))) => {
                self.record(SourceObservation::Observed {
                    demanded: demanded.to_owned(),
                    path,
                    content_identity: content_identity(bytes),
                    bytes: bytes.len() as u64,
                });
                SourceResponse::Source(bytes.clone())
            }
            Ok((_, DeclaredSource::Unreadable)) => {
                self.refuse(demanded, UnavailableReason::Ambiguous)
            }
            Ok((_, DeclaredSource::NotAFile)) => self.refuse(demanded, UnavailableReason::NotAFile),
            Ok((_, DeclaredSource::TooLarge)) => {
                let refusal = source_refusal(SourceFileUnavailable::TooLarge);
                self.record_unavailable(demanded, refusal_reason(refusal));
                SourceResponse::Refused(refusal)
            }
            Err(reason) => self.refuse(demanded, reason),
        }
    }

    /// Serve the declared entries of the directory holding `demanded`, under
    /// the admission rule `HostSourceObservations` applies to a real listing.
    fn list(&self, demanded: &str) -> Option<Vec<String>> {
        let Some(directory) = sibling_directory(demanded) else {
            self.record_unavailable(demanded, UnavailableReason::NamespaceDenied.as_str());
            return None;
        };
        let directory = declared_path_key(&directory, self.platform);
        let Some(entries) = self.listings.get(&directory) else {
            self.record_unavailable(demanded, self.undeclared_source_reason().as_str());
            return None;
        };
        // A declared directory outside the root escapes it just as a real one does.
        if !declared_contains(&self.admitted_root, &directory, self.platform) {
            self.record_unavailable(demanded, UnavailableReason::Escapes.as_str());
            return None;
        }
        self.record(SourceObservation::Listed {
            demanded: demanded.to_owned(),
            path: directory,
            content_identity: entries_identity(entries),
            entries: entries.len() as u64,
        });
        Some(entries.clone())
    }

    fn refuse(&self, demanded: &str, reason: UnavailableReason) -> SourceResponse {
        self.record_unavailable(demanded, reason.as_str());
        SourceResponse::Refused(SourceRefusal::Unavailable(reason))
    }

    fn record_unavailable(&self, demanded: &str, reason: &'static str) {
        self.record(SourceObservation::Unavailable {
            demanded: demanded.to_owned(),
            reason,
        });
    }

    fn record(&self, observation: SourceObservation) {
        self.observations
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(observation);
    }
}

impl SourceProvider for DeclaredSourceObservations {
    fn observations(&self) -> Vec<SourceObservation> {
        self.observations
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }
}

impl SourceResolver for DeclaredSourceObservations {
    fn source_project_root(&self) -> Option<&str> {
        Some(self.admitted_root.as_str())
    }

    fn retains_pid_file(&self, path: &str) -> bool {
        self.retained_pid_files
            .contains(&declared_path_key(path, self.platform))
    }

    fn records_archive_writes(&self) -> bool {
        self.archive_snapshots.is_some()
    }

    fn record_archive_bytes(&self, bytes: &[u8], limits: &AnalysisLimits) -> Option<String> {
        let snapshots = self.archive_snapshots.as_ref()?;
        if bytes.len() as u64 > limits.max_source_bytes {
            return None;
        }
        let key = format!("{:x}", Sha256::digest(bytes));
        let mut snapshots = snapshots.lock().unwrap_or_else(|error| error.into_inner());
        if !snapshots.contains_key(&key) {
            let retained = snapshots.values().map(Vec::len).sum::<usize>();
            if retained as u64 + bytes.len() as u64 > limits.max_analysis_bytes
                || snapshots.len() as u64 >= limits.max_resolved_source_files
            {
                return None;
            }
            snapshots.insert(key.clone(), bytes.to_vec());
        }
        Some(key)
    }

    fn resolve(&self, request: SourceRequest<'_>) -> SourceResponse {
        let mut served = self
            .served
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let key = (
            request.path.to_owned(),
            admission(request.purpose, &self.home),
        );
        if let Some(response) = served.get(&key) {
            return response.clone();
        }
        let response = if request.namespace == SourceNamespace::Repository {
            // Nah indexes no repository view, whoever supplies the bytes.
            self.refuse(request.path, UnavailableReason::NamespaceDenied)
        } else {
            self.serve(request.path, key.1.clone())
        };
        served.insert(key, response.clone());
        response
    }

    /// The declared counterpart of the host's proof: a change reaches a source
    /// only through the identity of the source or a directory holding it.
    fn source_mutation_disjoint(
        &self,
        resource: &ResourceExpr,
        request: SourceRequest<'_>,
    ) -> bool {
        if request.namespace != SourceNamespace::Host {
            return false;
        }
        let Some(source) = self.identity(request.path) else {
            return false;
        };
        changed_paths(resource).is_some_and(|changed| {
            changed.into_iter().all(|written| {
                self.identity(written).is_some_and(|written| {
                    if self.platform == Platform::Windows {
                        !lexically_contains(&written, &source, self.platform)
                    } else {
                        !Path::new(&source).starts_with(&written)
                    }
                })
            })
        })
    }

    /// A declaration closes the world one path at a time, so only a directory
    /// whose entries the caller declared answers a sibling demand.
    fn siblings(&self, path: &str) -> Option<Vec<String>> {
        let mut listed = self
            .listed
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(entries) = listed.get(path) {
            return entries.clone();
        }
        let entries = self.list(path);
        listed.insert(path.to_owned(), entries.clone());
        entries
    }

    /// Absence is proven the way a host listing proves it, beneath the same
    /// root: a declared directory holds no native extension for the stem, or
    /// the directory does not exist because nothing is declared beneath it. A
    /// directory known only through a declared file has unproven entries.
    fn python_native_candidates_absent(&self, request: SourceRequest<'_>) -> bool {
        let Some(directory) = sibling_directory(request.path) else {
            return false;
        };
        let directory = declared_path_key(&directory, self.platform);
        if request.namespace != SourceNamespace::Host
            || !declared_contains(&self.admitted_root, &directory, self.platform)
        {
            return false;
        }
        let stem = request.path.rsplit('/').next().unwrap_or_default();
        match self.listings.get(&directory) {
            Some(entries) => !entries.iter().any(|entry| {
                native_extension_candidate(entry.rsplit('/').next().unwrap_or_default(), stem)
            }),
            None => {
                !self.undeclared_sources_unobserved
                    && !self
                        .declared
                        .keys()
                        .any(|path| declared_contains(&directory, path, self.platform))
            }
        }
    }
}

/// Declared POSIX spellings preserve case even on macOS; Windows aliases
/// retain the replay's existing case- and separator-folded lookup.
fn declared_path_key(path: &str, platform: Platform) -> String {
    fold_path_spelling(
        path,
        PathIdentity::new(platform, Some(platform == Platform::Windows)),
    )
}

fn declared_contains(root: &str, path: &str, platform: Platform) -> bool {
    if platform == Platform::Windows {
        lexically_contains(root, path, platform)
    } else {
        Path::new(path).starts_with(root)
    }
}

/// Windows UNC and drive spelling must be recognized even on Unix hosts.
fn windows_absolute(path: &str) -> bool {
    AbsolutePath::new(Platform::Windows, path.replace('/', "\\")).is_ok()
}

/// Windows ancestors preserve the drive or UNC share root, not the host's root.
fn windows_ancestors(path: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(path), |path| {
        let (parent, _) = path.rsplit_once('/')?;
        if parent.len() == 2 && path.len() > 3 && parent.ends_with(':') {
            Some(&path[..3])
        } else if windows_absolute(parent) {
            Some(parent)
        } else {
            None
        }
    })
}

/// Every filesystem path a change to `resource` can reach, or `None` when the
/// resource does not name its paths: a pattern, a computed value, or something
/// other than a filesystem path.
fn changed_paths(resource: &ResourceExpr) -> Option<Vec<&str>> {
    match resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => Some(vec![path.as_str()]),
        ResourceExpr::Pattern {
            pattern: ResourcePattern::FsPath { glob, .. },
        } if !glob.contains(['*', '?', '[', '{', '\\']) => Some(vec![glob.as_str()]),
        ResourceExpr::Union { alternatives } => {
            alternatives
                .iter()
                .try_fold(Vec::new(), |mut paths, alternative| {
                    paths.extend(changed_paths(alternative)?);
                    Some(paths)
                })
        }
        _ => None,
    }
}

/// The directory whose entries answer a sibling demand for `demanded`.
///
/// Only an absolute spelling names a host directory: a relative one belongs to
/// the repository view Nah does not index, exactly as `resolve` refuses it.
fn sibling_directory(demanded: &str) -> Option<String> {
    let entry = demanded.strip_prefix('/')?;
    let directory = entry
        .rsplit_once('/')
        .map_or("", |(directory, _)| directory);
    Some(format!("/{directory}"))
}

/// Reasons the engine already publishes in boundary evidence; Nah adds none.
fn source_refusal(unavailable: SourceFileUnavailable) -> SourceRefusal {
    match unavailable {
        SourceFileUnavailable::TooLarge => SourceRefusal::Limit {
            limit: "max_source_bytes",
        },
        SourceFileUnavailable::Missing => SourceRefusal::Unavailable(UnavailableReason::Missing),
        SourceFileUnavailable::NotAFile => SourceRefusal::Unavailable(UnavailableReason::NotAFile),
        SourceFileUnavailable::Escaped => SourceRefusal::Unavailable(UnavailableReason::Escapes),
        SourceFileUnavailable::Ambiguous | SourceFileUnavailable::Unavailable => {
            SourceRefusal::Unavailable(UnavailableReason::Ambiguous)
        }
        SourceFileUnavailable::Denied => {
            SourceRefusal::Unavailable(UnavailableReason::PermissionDenied)
        }
    }
}

/// Listing refusals publish the reasons a byte read publishes, except that the
/// size limit names the entry bound a listing actually applies.
fn listing_reason(unavailable: SourceFileUnavailable) -> &'static str {
    match unavailable {
        SourceFileUnavailable::TooLarge => SOURCE_ENTRIES_LIMIT,
        other => refusal_reason(source_refusal(other)),
    }
}

fn refusal_reason(refusal: SourceRefusal) -> &'static str {
    match refusal {
        SourceRefusal::Unavailable(reason) => reason.as_str(),
        SourceRefusal::Limit { limit } => limit,
    }
}

/// Identifies exactly the entry names served, so a directory that gains or
/// loses an entry cannot reuse an earlier analysis.
fn entries_identity(entries: &[String]) -> String {
    content_identity(entries.join("\n").as_bytes())
}

fn content_identity(bytes: &[u8]) -> String {
    let mut digest = Sha256::new();
    digest.update(bytes);
    format!("{:x}", digest.finalize())
}

// Real temporary files are the point: the provider is only interesting against a
// real host filesystem.
#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use effinterp_engine::SourcePurpose;
    use nah_proto::ctx::Platform;
    use std::time::Duration;

    fn provider(root: &std::path::Path, deadline: InvocationDeadline) -> HostSourceObservations {
        HostSourceObservations::new(
            AbsolutePath::new(Platform::Linux, root.to_str().unwrap()).unwrap(),
            AbsolutePath::new(Platform::Linux, root.to_str().unwrap()).unwrap(),
            1024,
            deadline,
        )
    }

    fn request(path: &str) -> SourceRequest<'_> {
        SourceRequest {
            path,
            namespace: SourceNamespace::Host,
            purpose: SourcePurpose::DependencySource,
            requester_language: Some("python"),
        }
    }

    #[test]
    fn one_observation_reads_each_demanded_file_once_and_keeps_its_identity() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::write(root.join("helper.py"), b"import os\n").unwrap();
        let path = root.join("helper.py");
        let path = path.to_str().unwrap();
        let sources = provider(&root, InvocationDeadline::after(Duration::from_secs(30)));
        let first = sources.resolve(request(path));
        let second = sources.resolve(request(path));
        assert_eq!(first, SourceResponse::Source(b"import os\n".to_vec()));
        assert_eq!(first, second);
        let observations = sources.observations();
        assert_eq!(observations.len(), 1);
        let SourceObservation::Observed {
            content_identity: observed_identity,
            ..
        } = &observations[0]
        else {
            panic!("{observations:?}");
        };
        assert_eq!(observed_identity, &content_identity(b"import os\n"));
    }

    // The live provider must serve root-level sources and named runtime files
    // outside the work tree without expanding admission to their neighbours.
    #[test]
    fn repository_sources_and_named_runtime_records_share_host_and_declared_admission() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(root.join("repo/.git")).unwrap();
        std::fs::create_dir_all(root.join("repo/subdir")).unwrap();
        let home = root.join("home");
        let files = [
            ("repo/.git/HEAD", "ref: refs/heads/main\n"),
            ("repo/.git/config", "[alias]\n x = !bash clean.sh\n"),
            ("repo/clean.sh", "printf ok\n"),
            ("home/.gitconfig", "[alias]\n x = !bash clean.sh\n"),
            ("home/.claude/settings.json", r#"{"model":"sonnet"}"#),
            ("home/.claude/settings.local.json", "{}"),
            ("home/.codex/hooks.json", "{}"),
            ("home/.codex/config.toml", "model = 'test'"),
            ("home/.gemini/config/hooks.json", "{}"),
            ("home/.cursor/hooks.json", "{}"),
            ("home/.hermes/config.yaml", "hooks: {}"),
            ("home/.grok/hooks/check.json", "{}"),
            ("home/.claude/other.json", "{}"),
            ("home/.grok/hooks/check.txt", ""),
            ("outside.sh", "printf outside\n"),
            ("elsewhere/.claude/settings.json", "{}"),
            ("home/backup/.claude/settings.json", "{}"),
            ("repo/.claude/settings.json", "{}"),
        ];
        let mut declared = BTreeMap::new();
        for (path, source) in files {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, source).unwrap();
            declared.insert(
                path.to_str().unwrap().to_owned(),
                DeclaredSource::Contents(source.as_bytes().to_vec()),
            );
        }
        let oversized = root.join("home/.grok/hooks/oversized.json");
        std::fs::write(&oversized, " ".repeat(1025)).unwrap();
        declared.insert(
            oversized.to_str().unwrap().to_owned(),
            DeclaredSource::TooLarge,
        );
        let alias = root.join("home/.grok/hooks/link.json");
        declared.insert(
            alias.to_str().unwrap().to_owned(),
            DeclaredSource::Contents(b"printf outside\n".to_vec()),
        );
        let cwd = root.join("repo/subdir");
        let home_identity = home.clone();
        #[cfg(unix)]
        let home = {
            let alias = root.join("home-alias");
            std::os::unix::fs::symlink(&home, &alias).unwrap();
            alias
        };
        let home = AbsolutePath::new(Platform::Linux, home.to_str().unwrap()).unwrap();
        let host = HostSourceObservations::new(
            AbsolutePath::new(Platform::Linux, cwd.to_str().unwrap()).unwrap(),
            home.clone(),
            1024,
            InvocationDeadline::after(Duration::from_secs(30)),
        );
        let declared = DeclaredSourceObservations::new(
            Platform::Linux,
            AbsolutePath::new(Platform::Linux, cwd.to_str().unwrap()).unwrap(),
            home.clone(),
            declared,
            BTreeMap::new(),
            BTreeMap::from([
                (
                    alias.to_str().unwrap().to_owned(),
                    root.join("outside.sh").to_str().unwrap().to_owned(),
                ),
                (
                    home.as_str().to_owned(),
                    home_identity.to_str().unwrap().to_owned(),
                ),
            ]),
        );
        for (path, source) in files {
            let path = root.join(path);
            let path = path.to_str().unwrap();
            let expected = if [
                "/outside.sh",
                "/.claude/other.json",
                "/.grok/hooks/check.txt",
                "/elsewhere/.claude/settings.json",
                "/home/backup/.claude/settings.json",
            ]
            .iter()
            .any(|suffix| path.ends_with(suffix))
            {
                SourceResponse::Refused(SourceRefusal::Unavailable(UnavailableReason::Escapes))
            } else {
                SourceResponse::Source(source.as_bytes().to_vec())
            };
            let input_request = SourceRequest {
                purpose: SourcePurpose::InvocationInput,
                ..request(path)
            };
            assert_eq!(host.resolve(input_request), expected);
            assert_eq!(declared.resolve(input_request), expected);
            // The new exception is for direct inputs, not dependency traversal.
            if !path.starts_with(root.join("repo").to_str().unwrap())
                && nah_proto::labels::autorun::runtime_hook_config(path, Platform::Linux).is_some()
            {
                let refused =
                    SourceResponse::Refused(SourceRefusal::Unavailable(UnavailableReason::Escapes));
                assert_eq!(host.resolve(request(path)), refused);
                assert_eq!(declared.resolve(request(path)), refused);
            }
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.join("outside.sh"), &alias).unwrap();
            assert_eq!(
                host.resolve(SourceRequest {
                    purpose: SourcePurpose::InvocationInput,
                    ..request(alias.to_str().unwrap())
                }),
                SourceResponse::Refused(SourceRefusal::Unavailable(UnavailableReason::Escapes))
            );
        }
        assert_eq!(
            declared.resolve(SourceRequest {
                purpose: SourcePurpose::InvocationInput,
                ..request(alias.to_str().unwrap())
            }),
            SourceResponse::Refused(SourceRefusal::Unavailable(UnavailableReason::Escapes))
        );
        for (path, refusal) in [
            (
                oversized,
                SourceRefusal::Limit {
                    limit: "max_source_bytes",
                },
            ),
            (
                root.join("home/.grok/hooks/missing.json"),
                SourceRefusal::Unavailable(UnavailableReason::Missing),
            ),
        ] {
            let demand = SourceRequest {
                purpose: SourcePurpose::InvocationInput,
                ..request(path.to_str().unwrap())
            };
            assert_eq!(host.resolve(demand), SourceResponse::Refused(refusal));
            assert_eq!(declared.resolve(demand), SourceResponse::Refused(refusal));
        }
    }

    #[test]
    fn an_expired_budget_refuses_further_reads_by_its_limit_name() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::write(root.join("helper.py"), b"import os\n").unwrap();
        let deadline = InvocationDeadline::after(Duration::from_secs(30));
        deadline.expire();
        let sources = provider(&root, deadline);
        let path = root.join("helper.py");
        assert_eq!(
            sources.resolve(request(path.to_str().unwrap())),
            SourceResponse::Refused(SourceRefusal::Limit {
                limit: SOURCE_DEADLINE_LIMIT
            })
        );
        assert!(matches!(
            sources.observations().as_slice(),
            [SourceObservation::Unavailable { reason, .. }] if *reason == SOURCE_DEADLINE_LIMIT
        ));
    }

    #[test]
    fn declared_sources_serve_only_admitted_declarations() {
        let root = AbsolutePath::new(Platform::Linux, "/workspace/project/subdir").unwrap();
        let sources = DeclaredSourceObservations::new(
            Platform::Linux,
            root,
            AbsolutePath::new(Platform::Linux, "/home/test").unwrap(),
            BTreeMap::from([
                (
                    "/workspace/project/.git/HEAD".to_owned(),
                    DeclaredSource::Contents(b"ref: refs/heads/main\n".to_vec()),
                ),
                (
                    "/workspace/project/helper.py".to_owned(),
                    DeclaredSource::Unreadable,
                ),
                (
                    "/home/test/.cargo/.crates2.json".to_owned(),
                    DeclaredSource::Contents(b"{}".to_vec()),
                ),
                (
                    "/home/test/.cargo/credentials.toml".to_owned(),
                    DeclaredSource::Contents(b"token\n".to_vec()),
                ),
            ]),
            BTreeMap::from([(
                "/workspace/project".to_owned(),
                vec!["/workspace/project/helper.py".to_owned()],
            )]),
            BTreeMap::new(),
        );

        // Declared bytes under the admitted root are served exactly.
        assert_eq!(
            sources.resolve(request("/workspace/project/.git/HEAD")),
            SourceResponse::Source(b"ref: refs/heads/main\n".to_vec())
        );
        // A declared file whose bytes are undeclared is unproven, not empty.
        assert_eq!(
            sources.resolve(request("/workspace/project/helper.py")),
            SourceResponse::Refused(SourceRefusal::Unavailable(UnavailableReason::Ambiguous))
        );
        // An undeclared path does not exist, exactly as on an unobserved host.
        assert_eq!(
            sources.resolve(request("/workspace/project/absent.py")),
            SourceResponse::Refused(SourceRefusal::Unavailable(UnavailableReason::Missing))
        );
        // Cargo's install registry is the one file admitted beside the root.
        assert_eq!(
            sources.resolve(request("/home/test/.cargo/.crates2.json")),
            SourceResponse::Source(b"{}".to_vec())
        );
        // Declaring any other path outside the root does not admit it, its
        // neighbours in the install root included.
        assert_eq!(
            sources.resolve(request("/home/test/.cargo/credentials.toml")),
            SourceResponse::Refused(SourceRefusal::Unavailable(UnavailableReason::Escapes))
        );
        assert_eq!(
            sources.observations(),
            [
                SourceObservation::Observed {
                    demanded: "/workspace/project/.git/HEAD".to_owned(),
                    path: "/workspace/project/.git/HEAD".to_owned(),
                    content_identity: content_identity(b"ref: refs/heads/main\n"),
                    bytes: 21,
                },
                SourceObservation::Unavailable {
                    demanded: "/workspace/project/helper.py".to_owned(),
                    reason: "ambiguous",
                },
                SourceObservation::Unavailable {
                    demanded: "/workspace/project/absent.py".to_owned(),
                    reason: "missing",
                },
                SourceObservation::Observed {
                    demanded: "/home/test/.cargo/.crates2.json".to_owned(),
                    path: "/home/test/.cargo/.crates2.json".to_owned(),
                    content_identity: content_identity(b"{}"),
                    bytes: 2,
                },
                SourceObservation::Unavailable {
                    demanded: "/home/test/.cargo/credentials.toml".to_owned(),
                    reason: "escapes",
                },
            ]
        );
    }

    #[test]
    fn declared_posix_sources_join_using_fixture_separators() {
        let sources = DeclaredSourceObservations::new(
            Platform::Linux,
            AbsolutePath::new(Platform::Linux, "/repo/src").unwrap(),
            AbsolutePath::new(Platform::Linux, "/home/test").unwrap(),
            BTreeMap::from([(
                "/repo/src/tool.py".into(),
                DeclaredSource::Contents(Vec::new()),
            )]),
            BTreeMap::new(),
            BTreeMap::from([("/repo/src".into(), "/actual/src".into())]),
        );
        assert_eq!(
            sources.resolve(request("tool.py")),
            SourceResponse::Source(Vec::new())
        );
        assert_eq!(
            sources.identity("tool.py").as_deref(),
            Some("/actual/src/tool.py")
        );
        assert_eq!(
            sources.identity("/repo/src").as_deref(),
            Some("/actual/src")
        );
    }

    #[test]
    fn declared_macos_home_hooks_use_the_fixture_platform_without_folding_source_keys() {
        let absolute = |path: &str| AbsolutePath::new(Platform::Macos, path).unwrap();
        let hook = "/Users/Test/.GROK/hooks/check.json";
        let other_home = "/Users/test/.GROK/hooks/check.json";
        let project_source = "/Repo/Module.py";
        let sources = DeclaredSourceObservations::new(
            Platform::Macos,
            absolute("/Repo"),
            absolute("/Users/Test"),
            BTreeMap::from([
                (hook.into(), DeclaredSource::Contents(b"{}".to_vec())),
                (other_home.into(), DeclaredSource::Contents(b"{}".to_vec())),
                (
                    project_source.into(),
                    DeclaredSource::Contents(b"ordinary".to_vec()),
                ),
            ]),
            BTreeMap::new(),
            BTreeMap::new(),
        );
        let direct = |path| SourceRequest {
            purpose: SourcePurpose::InvocationInput,
            ..request(path)
        };
        assert_eq!(
            sources.resolve(direct(hook)),
            SourceResponse::Source(b"{}".to_vec())
        );
        assert_eq!(
            sources.resolve(direct(other_home)),
            SourceResponse::Refused(SourceRefusal::Unavailable(UnavailableReason::Escapes))
        );
        assert_eq!(
            sources.resolve(direct(project_source)),
            SourceResponse::Source(b"ordinary".to_vec())
        );
        assert_eq!(sources.source_project_root(), Some("/Repo"));
    }

    // A Windows replay must serve the same file on a Unix host and keep a
    // change through a differently cased alias from being called disjoint.
    #[test]
    fn declared_windows_sources_use_the_replayed_path_syntax() {
        let root = AbsolutePath::new(Platform::Windows, r"C:\Work\Project\src").unwrap();
        let sources = DeclaredSourceObservations::new(
            Platform::Windows,
            root,
            AbsolutePath::new(Platform::Windows, r"C:\Users\test").unwrap(),
            BTreeMap::from([
                (
                    r"C:\Work\Project\.git\HEAD".into(),
                    DeclaredSource::Contents(Vec::new()),
                ),
                (
                    r"C:\Work\Project\src\Tool.py".into(),
                    DeclaredSource::Contents(b"print('ok')".to_vec()),
                ),
                (
                    r"C:\Users\test\.codex\hooks.json".into(),
                    DeclaredSource::Contents(b"{}".to_vec()),
                ),
                (
                    r"C:\Users\test\backup\.codex\hooks.json".into(),
                    DeclaredSource::Contents(b"{}".to_vec()),
                ),
                (
                    r"D:\Tools\Tool.py".into(),
                    DeclaredSource::Contents(Vec::new()),
                ),
            ]),
            BTreeMap::new(),
            BTreeMap::from([(r"C:\Work\Project\src".into(), r"C:\Actual\Source".into())]),
        );
        assert_eq!(sources.source_project_root(), Some("c:/work/project"));
        for path in [
            "tool.py",
            r"C:\WORK\Project\src\TOOL.py",
            "c:/work/project/src/tool.py",
        ] {
            assert_eq!(
                sources.resolve(request(path)),
                SourceResponse::Source(b"print('ok')".to_vec())
            );
        }
        assert_eq!(
            sources.resolve(request(r"D:\Tools\Tool.py")),
            SourceResponse::Refused(SourceRefusal::Unavailable(UnavailableReason::Escapes))
        );
        assert_eq!(
            sources.resolve(SourceRequest {
                purpose: SourcePurpose::LaunchedExecutable,
                ..request(r"D:\Tools\Tool.py")
            }),
            SourceResponse::Source(Vec::new())
        );
        for (path, expected) in [
            (
                r"c:\USERS\TEST\.CODEX\HOOKS.JSON",
                SourceResponse::Source(b"{}".to_vec()),
            ),
            (
                r"c:\users\test\backup\.codex\hooks.json",
                SourceResponse::Refused(SourceRefusal::Unavailable(UnavailableReason::Escapes)),
            ),
        ] {
            assert_eq!(
                sources.resolve(SourceRequest {
                    purpose: SourcePurpose::InvocationInput,
                    ..request(path)
                }),
                expected
            );
        }
        let changed = |path: &str| ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path: path.into() },
        };
        assert!(
            !sources.source_mutation_disjoint(
                &changed(r"c:\actual\SOURCE\tool.py"),
                request("tool.py")
            )
        );
        assert!(!sources.source_mutation_disjoint(
            &changed(r"C:\Actual\Source"),
            request("C:/Work/Project/src/TOOL.py")
        ));
        assert!(sources.source_mutation_disjoint(&changed(r"C:\Actual\Other"), request("tool.py")));
    }

    #[test]
    fn declared_siblings_answer_only_for_a_declared_directory() {
        let root = AbsolutePath::new(Platform::Linux, "/workspace/project").unwrap();
        let sources = DeclaredSourceObservations::new(
            Platform::Linux,
            root,
            AbsolutePath::new(Platform::Linux, "/home/test").unwrap(),
            BTreeMap::new(),
            BTreeMap::from([
                (
                    "/workspace/project".to_owned(),
                    vec!["/workspace/project/main.tf".to_owned()],
                ),
                ("/outside".to_owned(), vec!["/outside/main.tf".to_owned()]),
            ]),
            BTreeMap::new(),
        );

        // The directory holding the demanded entry answers, once per demand.
        let entries = vec!["/workspace/project/main.tf".to_owned()];
        assert_eq!(
            sources.siblings("/workspace/project/.anchor"),
            Some(entries.clone())
        );
        assert_eq!(sources.siblings("/workspace/project/."), Some(entries));
        // An undeclared directory proves nothing about its entries, and a
        // declared one outside the root escapes it as a real listing does.
        assert_eq!(sources.siblings("/workspace/project/src/.anchor"), None);
        assert_eq!(sources.siblings("/outside/.anchor"), None);
        // A relative spelling names the repository view Nah does not index.
        assert_eq!(sources.siblings("src/."), None);
        assert_eq!(
            sources.observations(),
            [
                SourceObservation::Listed {
                    demanded: "/workspace/project/.anchor".to_owned(),
                    path: "/workspace/project".to_owned(),
                    content_identity: content_identity(b"/workspace/project/main.tf"),
                    entries: 1,
                },
                SourceObservation::Listed {
                    demanded: "/workspace/project/.".to_owned(),
                    path: "/workspace/project".to_owned(),
                    content_identity: content_identity(b"/workspace/project/main.tf"),
                    entries: 1,
                },
                SourceObservation::Unavailable {
                    demanded: "/workspace/project/src/.anchor".to_owned(),
                    reason: "missing",
                },
                SourceObservation::Unavailable {
                    demanded: "/outside/.anchor".to_owned(),
                    reason: "escapes",
                },
                SourceObservation::Unavailable {
                    demanded: "src/.".to_owned(),
                    reason: "namespace_denied",
                },
            ]
        );
    }

    #[test]
    fn declared_native_candidates_are_absent_only_where_the_declaration_proves_it() {
        let root = AbsolutePath::new(Platform::Linux, "/workspace/project").unwrap();
        let sources = DeclaredSourceObservations::new(
            Platform::Linux,
            root,
            AbsolutePath::new(Platform::Linux, "/home/test").unwrap(),
            BTreeMap::from([(
                "/workspace/project/pkg/mod.py".to_owned(),
                DeclaredSource::Contents(Vec::new()),
            )]),
            BTreeMap::from([
                (
                    "/workspace/project".to_owned(),
                    vec![
                        "/workspace/project/helper.py".to_owned(),
                        "/workspace/project/fast.cpython-312-x86_64-linux-gnu.so".to_owned(),
                    ],
                ),
                ("/outside".to_owned(), vec!["/outside/helper.py".to_owned()]),
            ]),
            BTreeMap::new(),
        );
        let absent = |path| sources.python_native_candidates_absent(request(path));

        // A declared listing proves which stems have a native extension.
        assert!(absent("/workspace/project/helper"));
        assert!(!absent("/workspace/project/fast"));
        // A directory with nothing declared beneath it does not exist.
        assert!(absent("/workspace/project/helper/__init__"));
        // One known only through a declared file has unproven entries.
        assert!(!absent("/workspace/project/pkg/mod"));
        // A listing outside the root escapes it, as a host listing does.
        assert!(!absent("/outside/helper"));

        let sources = sources.with_unobserved_undeclared_sources();
        assert!(
            sources
                .identity("/workspace/project/helper/__init__.py")
                .is_none()
        );
        assert!(sources.python_native_candidates_absent(request("/workspace/project/helper")));
        assert!(
            !sources.python_native_candidates_absent(request("/workspace/project/helper/__init__"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn host_siblings_list_one_admitted_directory_and_record_what_they_served() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::write(root.join("main.tf"), b"resource \"t\" \"n\" {}\n").unwrap();
        let outside = tempfile::tempdir().unwrap();
        let outside = std::fs::canonicalize(outside.path()).unwrap();
        std::fs::write(outside.join("id_rsa"), b"private").unwrap();
        let sources = provider(&root, InvocationDeadline::after(Duration::from_secs(30)));

        let anchor = root.join(".anchor");
        let anchor = anchor.to_str().unwrap();
        let listed = sources.siblings(anchor).unwrap();
        assert_eq!(listed, [root.join("main.tf").to_str().unwrap().to_owned()]);
        // One demand lists one directory once, however often it is repeated.
        assert_eq!(sources.siblings(anchor), Some(listed.clone()));
        // A directory outside the admitted root serves no entry name at all.
        let escape = outside.join(".anchor");
        assert_eq!(sources.siblings(escape.to_str().unwrap()), None);
        assert_eq!(
            sources.observations(),
            [
                SourceObservation::Listed {
                    demanded: anchor.to_owned(),
                    path: root.to_str().unwrap().to_owned(),
                    content_identity: content_identity(listed[0].as_bytes()),
                    entries: 1,
                },
                SourceObservation::Unavailable {
                    demanded: escape.to_str().unwrap().to_owned(),
                    reason: "escapes",
                },
            ]
        );
    }

    #[test]
    fn an_indexed_repository_namespace_has_no_host_mapping() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let sources = provider(&root, InvocationDeadline::after(Duration::from_secs(30)));
        assert_eq!(
            sources.resolve(SourceRequest {
                namespace: SourceNamespace::Repository,
                ..request("helper.py")
            }),
            SourceResponse::Refused(SourceRefusal::Unavailable(
                UnavailableReason::NamespaceDenied
            ))
        );
    }
}
