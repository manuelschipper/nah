use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, Condition, CoverageLevel, Domain,
    Effect, ExecutionInputReason, ExecutionInputRole, ExecutionPhase, ExecutionSelector,
    PathPlatform, ProvenanceKind, ProvenanceNode, ProvenanceRef, ResourceExpr,
};

use crate::SourcePurpose;
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::{
    RuntimeSourceLanguage, RuntimeSourceOutcome, runtime_searched_source, runtime_unobserved_input,
};
use crate::word::Word;

/// What a PATH search established for a slash-free argv[0].
pub(super) struct PathSelection {
    /// The source-selection outcome; `None` lets the basename model run.
    pub(super) outcome: Option<RuntimeSourceOutcome>,
    /// The selected entry, its followed executable identity and certificate.
    pub(super) certified: Option<CertifiedPath>,
    /// The search could not establish which program runs: an analysis limit
    /// left an entry unasked, an earlier step Nah cannot read may have
    /// changed an entry, or PATH holds entries Nah cannot read. The command
    /// is judged by the name it spells, as typed alone where PATH goes
    /// unsearched: the basename model's effects stand as they do there, and
    /// nothing it prints is trusted. Where a limit cut the search
    /// (`limit_cut`), they are only possible, so none undoes an earlier step.
    pub(super) judged_by_name: bool,
    /// An analysis limit cut the search, so Nah never asked which program
    /// holds the name: what it prints is unknown. A lookup an unread step
    /// left in doubt keeps what the program prints, as the command typed
    /// alone does, where PATH goes unsearched.
    pub(super) limit_cut: bool,
    /// PATH, or PATHEXT where Windows reads it, holds a value Nah cannot
    /// read at all, as one the call reads at run time (`read p;
    /// PATH="$p"`), so no entry was searched: which program holds the name
    /// is unknown (`program_identity::launch_identity_doubted`). A search
    /// that read the entries the call spells, and left only an inherited
    /// tail unread, does not set it.
    pub(super) search_path_unreadable: bool,
}

pub(super) struct CertifiedPath {
    pub(super) entry: String,
    pub(super) path: String,
    pub(super) certificate: ProvenanceRef,
}

pub use effinterp_proto::PATH_SEARCH_MODEL;

/// A PATH search that certified a binary with every earlier entry observed
/// absent and nothing in doubt, kept so that a later launch of the same
/// command word, over the same absolute candidates, takes its observations
/// instead of searching again where the plan reads the same
/// (`PlanBuilder::plan_reads_as_at`): the sibling arms of a
/// working-directory choice (`cd a || cd b; tool`), whose candidates no
/// directory changes. A search with a script, a possible launch, a gap or an
/// entry in doubt is never kept: each launch reads those again.
pub(crate) struct SharedPathSearch {
    /// The command word's launch site (`PlanBuilder::launch_site`), which
    /// every reading of one launch shares; each reading has an `arg0` node
    /// of its own.
    site: Vec<ProvenanceRef>,
    command: String,
    candidates: Vec<String>,
    shell_text_executable: bool,
    unread_steps: usize,
    mark: crate::builder::PlanReadingMark,
    entry: String,
    path: String,
    /// The candidates' host observations, which a reading's certificate
    /// cites beside its own `arg0`.
    observations: Vec<ProvenanceRef>,
}

/// The PATH a launcher gives its target from host configuration this
/// analysis does not observe, such as sudoers `secure_path`. A search on it
/// is the catalog lookup an unobserved ambient PATH gets: it certifies no
/// file, and the caller's PATH, which may not be the one searched, cannot
/// certify one either.
pub(crate) fn host_configured_search_path() -> ResourceExpr {
    ResourceExpr::Environment {
        name: "PATH".to_string(),
    }
}

/// The marker a model applies through when the program it describes is not
/// established (`program_identity::launch_identity_doubted`, or a PATH search
/// that ended unresolved): the name raises the model's dangers, but nothing
/// shows what the program does.
pub const UNESTABLISHED_IDENTITY_MODEL: &str = "process/unestablished-identity@v0";

/// Which of `effects` a model stated without establishing the program: they
/// descend from `UNESTABLISHED_IDENTITY_MODEL`, also through a wrapper whose
/// own identity was not established. Such an effect raises the name's
/// dangers, but it never shows what the program changed: it undoes no
/// earlier step and excuses nothing. Indexed like `effects`.
pub fn unestablished_identity_effects(
    provenance: &[ProvenanceNode],
    effects: &[Effect],
) -> Vec<bool> {
    let mut marked = Vec::with_capacity(provenance.len());
    for node in provenance {
        marked.push(
            matches!(&node.kind, ProvenanceKind::ModelApplication { model }
                if model == UNESTABLISHED_IDENTITY_MODEL)
                || node
                    .antecedents
                    .iter()
                    .any(|antecedent| marked.get(antecedent.0 as usize) == Some(&true)),
        );
    }
    effects
        .iter()
        .map(|effect| {
            effect
                .provenance
                .iter()
                .any(|reference| marked.get(reference.0 as usize) == Some(&true))
        })
        .collect()
}

/// The Windows launcher determines the list of file names searched in each
/// directory. Native Windows PATH uses `;` and Windows path components.
/// WSL uses the POSIX search in a Linux context, including the explicit `.exe`
/// suffix for interop: <https://learn.microsoft.com/windows/wsl/interop>.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum WindowsSearchShell {
    /// Native argv lookup through PATH: supplies .exe, not shell PATHEXT.
    /// <https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw>
    Direct,
    /// cmd searches cwd first unless NoDefaultCurrentDirectoryInExePath is set,
    /// then PATH, with PATHEXT for extensionless names.
    /// <https://learn.microsoft.com/windows-server/administration/windows-commands/path>
    /// <https://learn.microsoft.com/windows-server/administration/windows-commands/start>
    /// <https://learn.microsoft.com/windows/win32/api/processenv/nf-processenv-needcurrentdirectoryforexepathw>
    Cmd,
    /// PowerShell searches an explicit name, then .ps1 and PATHEXT, without
    /// an implicit cwd entry.
    /// <https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_command_precedence>
    /// <https://github.com/PowerShell/PowerShell/blob/master/src/System.Management.Automation/engine/CommandSearcher.cs>
    PowerShell,
    /// Git Bash (MSYS2) searches the exact name then .exe, not PATHEXT.
    /// Its POSIX PATH can contain drive mounts; the inherited native PATH
    /// may be joined to a colon-separated prefix by the call.
    /// <https://www.msys2.org/docs/filesystem-paths/>
    /// <https://cygwin.com/doc/preview/cygwin-ug-net/using-specialnames.html>
    Bash,
}

#[derive(Clone, Copy)]
enum SearchPathSyntax {
    Posix,
    Windows(WindowsSearchShell),
}

impl SearchPathSyntax {
    /// Split in the launcher's syntax without splitting a Windows drive
    /// prefix. Git Bash sees native inherited PATH combined with its own
    /// colon-separated assignments, so both separators can occur together.
    fn directories(self, path: &str) -> Vec<&str> {
        match self {
            Self::Posix => path.split(':').collect(),
            Self::Windows(WindowsSearchShell::Bash) => {
                let mut entries = Vec::new();
                let mut start = 0;
                for (index, byte) in path.bytes().enumerate() {
                    let entry = path.as_bytes()[start..index]
                        .strip_prefix(b"\"")
                        .unwrap_or(&path.as_bytes()[start..index]);
                    let drive_colon = byte == b':'
                        && entry.len() == 1
                        && entry[0].is_ascii_alphabetic()
                        && path
                            .as_bytes()
                            .get(index + 1)
                            .is_some_and(|next| matches!(next, b'/' | b'\\'));
                    if byte == b';' || byte == b':' && !drive_colon {
                        entries.push(&path[start..index]);
                        start = index + 1;
                    }
                }
                entries.push(&path[start..]);
                entries
            }
            Self::Windows(_) => path.split(';').collect(),
        }
    }

    fn candidates(
        self,
        path: &str,
        command: &str,
        pathext: &str,
        current_directory: bool,
        limit: usize,
    ) -> Vec<String> {
        let Self::Windows(shell) = self else {
            return path
                .split(':')
                .map(|directory| {
                    if directory.is_empty() {
                        command.to_string()
                    } else {
                        format!("{directory}/{command}")
                    }
                })
                .collect();
        };
        let has_extension = command
            .rsplit_once('.')
            .is_some_and(|(_, ext)| !ext.is_empty());
        let extensions = pathext
            .split(';')
            .filter(|ext| ext.starts_with('.') && ext.len() > 1 && !ext.contains(['/', '\\', ':']));
        let mut names = Vec::new();
        match shell {
            WindowsSearchShell::Cmd => {
                if has_extension {
                    names.push(command.to_string());
                } else {
                    names.extend(extensions.take(limit).map(|ext| format!("{command}{ext}")));
                }
            }
            WindowsSearchShell::PowerShell => {
                if has_extension {
                    names.push(command.to_string());
                }
                names.push(format!("{command}.ps1"));
                names.extend(extensions.take(limit).map(|ext| format!("{command}{ext}")));
            }
            WindowsSearchShell::Bash => {
                names.push(command.to_string());
                if !command.to_ascii_lowercase().ends_with(".exe") {
                    names.push(format!("{command}.exe"));
                }
            }
            WindowsSearchShell::Direct => {
                names.push(if has_extension {
                    command.to_string()
                } else {
                    format!("{command}.exe")
                });
            }
        }
        let directories = std::iter::once("")
            .filter(|_| shell == WindowsSearchShell::Cmd && current_directory)
            .chain(self.directories(path).into_iter().filter(|directory| {
                // PowerShell and cmd do not search an empty PATH segment.
                !directory.is_empty() || shell == WindowsSearchShell::Bash
            }));
        directories
            .flat_map(|directory| {
                let directory = directory.trim_matches('"');
                let directory = if shell == WindowsSearchShell::Bash {
                    crate::paths::drive_mount_path(directory, PathPlatform::Windows).into_owned()
                } else {
                    directory.to_string()
                };
                names.iter().map(move |name| {
                    if directory.is_empty() {
                        name.clone()
                    } else {
                        format!("{}\\{name}", directory.trim_end_matches(['/', '\\']))
                    }
                })
            })
            .take(limit)
            .collect()
    }

    fn resolve(self, cwd: Option<&str>, candidate: &str) -> Option<String> {
        match self {
            Self::Posix => {
                crate::paths::join_file(cwd, candidate).filter(|path| path.starts_with('/'))
            }
            Self::Windows(shell) => {
                let candidate = candidate.replace('\\', "/");
                let candidate = if candidate.starts_with('/') && !candidate.starts_with("//") {
                    if shell == WindowsSearchShell::Bash {
                        // Git Bash's /usr and other installation-relative mounts
                        // cannot be translated without its mount table.
                        return None;
                    }
                    let drive = cwd?.get(..2).filter(|drive| drive.ends_with(':'))?;
                    format!("{drive}{candidate}")
                } else {
                    candidate
                };
                crate::paths::join_file_on_platform(cwd, &candidate, PathPlatform::Windows)
                    .filter(|path| effinterp_proto::is_absolute_path(path, PathPlatform::Windows))
            }
        }
    }

    // Windows selects names by extension rather than a Unix execute bit.
    // Git Bash also searches extensionless scripts, whose execute permission
    // a native Windows path observation cannot establish.
    fn extension_selects_file(self, path: &str) -> bool {
        match self {
            Self::Posix => false,
            Self::Windows(WindowsSearchShell::Bash) => path
                .rsplit(['/', '\\'])
                .next()
                .is_some_and(|name| crate::models::windows_executable_stem(name).is_some()),
            Self::Windows(_) => true,
        }
    }
}

/// A literal PATH search can certify a host executable only from ordered observations.
pub(super) fn select_path_executable(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    provenance: ProvenanceRef,
    command_search_path: Option<ResourceExpr>,
    shell_text_executable: bool,
    windows_search_shell: WindowsSearchShell,
) -> PathSelection {
    let unsearched = |outcome| PathSelection {
        outcome,
        certified: None,
        judged_by_name: false,
        limit_cut: false,
        search_path_unreadable: false,
    };
    // A path runs as written rather than through `PATH`, and a Windows host
    // also writes one with `\`.
    let windows = ctx.os_dialect(builder) == effinterp_proto::OsDialect::Windows;
    let syntax = if windows {
        SearchPathSyntax::Windows(windows_search_shell)
    } else {
        SearchPathSyntax::Posix
    };
    let Some(command) = ctx.argv[0]
        .as_literal()
        .filter(|command| !(command.contains('/') || windows && command.contains('\\')))
    else {
        return unsearched(None);
    };
    // A wrapper can supply a PATH for a foreign launch. The caller's ambient
    // PATH only describes host launches.
    let host = builder.is_host_realm();
    // cmd searches its current directory before PATH, unless
    // NoDefaultCurrentDirectoryInExePath is set, whatever PATH holds.
    let cmd_searches_current_directory = windows
        && windows_search_shell == WindowsSearchShell::Cmd
        && ctx
            .environment_value("NoDefaultCurrentDirectoryInExePath")
            .is_none();
    let (path, mut unread_tail) = match command_search_path.or_else(|| {
        if host {
            ctx.environment_value("PATH")
        } else {
            ctx.nest.bound_environment_value("PATH")
        }
    }) {
        Some(ResourceExpr::Literal { value }) => (value, false),
        Some(path) if path == host_configured_search_path() => {
            return PathSelection {
                outcome: None,
                certified: None,
                judged_by_name: ctx.nest.search_path_unread_at_limit.get(),
                limit_cut: ctx.nest.search_path_unread_at_limit.get(),
                search_path_unreadable: false,
            };
        }
        // A host PATH Nah cannot read in full, as after a sourced file it
        // does not read (`source ~/.bashrc; export PATH="$HOME/bin:$PATH"`):
        // the entries the call spells ahead of the unread part are searched,
        // and a program found there is the call's own. Past them the command
        // is judged by the name it spells.
        Some(path) if host => match leading_search_entries(&path, syntax) {
            Some(leading) if builder.budget().observations.is_some() => (leading, true),
            // cmd still searches its current directory first; past it the
            // command is judged by its name.
            _ if cmd_searches_current_directory => (String::new(), true),
            _ => {
                unread_search_path(builder, ctx, command);
                return PathSelection {
                    outcome: None,
                    certified: None,
                    judged_by_name: true,
                    limit_cut: false,
                    search_path_unreadable: true,
                };
            }
        },
        Some(_) => {
            runtime_unobserved_input(
                builder,
                ctx,
                command,
                ExecutionInputRole::ExplicitInvocation,
                ExecutionPhase::Main,
                ExecutionSelector::SearchPath,
                ExecutionInputReason::Ambiguous,
            );
            return unsearched(None);
        }
        // With no PATH cmd's current directory is still searched; past it
        // the command is judged by its name, as after an unread PATH.
        None if cmd_searches_current_directory => (String::new(), true),
        None => return unsearched(None),
    };
    let pathext = if windows
        && matches!(
            windows_search_shell,
            WindowsSearchShell::Cmd | WindowsSearchShell::PowerShell
        ) {
        match ctx.environment_value("PATHEXT") {
            Some(ResourceExpr::Literal { value }) => value,
            Some(_) => {
                unread_search_path(builder, ctx, command);
                return PathSelection {
                    outcome: None,
                    certified: None,
                    judged_by_name: true,
                    limit_cut: false,
                    search_path_unreadable: true,
                };
            }
            None if windows_search_shell == WindowsSearchShell::Cmd
                && command
                    .rsplit_once('.')
                    .is_some_and(|(_, ext)| !ext.is_empty()) =>
            {
                String::new()
            }
            None => return unsearched(None),
        }
    } else {
        String::new()
    };
    // Windows searches a cross-product of directories and extensions. One
    // bounded host request covers each candidate batch in a directory.
    let max_candidates =
        ctx.nest
            .limits
            .max_observation_requests
            .saturating_mul(crate::MAX_PATH_CANDIDATES_PER_BATCH as u64)
            .saturating_add(ctx.nest.limits.max_resolved_source_files) as usize;
    let current_directory = !windows
        || windows_search_shell != WindowsSearchShell::Cmd
        || cmd_searches_current_directory;
    let mut candidates = syntax.candidates(
        &path,
        command,
        &pathext,
        current_directory,
        max_candidates.saturating_add(1),
    );
    if windows && candidates.len() > max_candidates {
        candidates.pop();
        unread_tail = true;
    }
    if host && builder.budget().observations.is_some() {
        return certified_path_search(
            builder,
            ctx,
            provenance,
            command,
            candidates,
            unread_tail,
            shell_text_executable,
            syntax,
        );
    }
    let candidates = if windows {
        let Some(resolved) = candidates
            .iter()
            .map(|candidate| syntax.resolve(ctx.runtime_cwd, candidate))
            .collect::<Option<Vec<_>>>()
        else {
            unread_search_path(builder, ctx, command);
            return PathSelection {
                outcome: None,
                certified: None,
                judged_by_name: true,
                limit_cut: false,
                search_path_unreadable: false,
            };
        };
        resolved
    } else {
        candidates
    };
    let outcome = runtime_searched_source(
        builder,
        ctx,
        provenance,
        command,
        candidates,
        ExecutionInputRole::ExplicitInvocation,
        ExecutionPhase::Main,
        ExecutionSelector::SearchPath,
        if shell_text_executable {
            RuntimeSourceLanguage::ShellExecutable
        } else {
            RuntimeSourceLanguage::Executable
        },
        true,
    );
    // A known foreign PATH without a source winner leaves the basename's
    // possible effects in the plan, just like an unobserved foreign PATH.
    if windows && unread_tail && outcome == RuntimeSourceOutcome::Missing {
        unread_search_path(builder, ctx, command);
        return PathSelection {
            outcome: None,
            certified: None,
            judged_by_name: true,
            limit_cut: false,
            search_path_unreadable: false,
        };
    }
    unsearched((host || outcome == RuntimeSourceOutcome::Selected).then_some(outcome))
}

/// Search PATH through host observations of each candidate, in order. The
/// first candidate that exists must be an executable file, and every earlier
/// one must be observed absent: that order proof certifies the executable,
/// and the certificate node names it with the observations as antecedents.
/// Each observation charges the analysis's `max_observation_requests`, so a
/// PATH longer than what remains of that bound meets a limit.
///
/// A step Nah cannot read never makes a later command look safer. An entry
/// the search cannot answer for, because a limit refused it, the host could
/// not decide it (`ambiguous`), an earlier step may have changed it
/// (`stale`), the answer is no executable file the shell would pass over,
/// or it lies relative to an unknown cwd, says nothing about which program
/// runs. So does the unread rest of a PATH the call spells only in part
/// (`unread_tail`). The search records the first such entry, still judges
/// the later candidates this plan wrote, certifies nothing, and leaves the
/// command to the model its name selects, as typed alone
/// (`PathSelection::judged_by_name`). A program found in a
/// host PATH folder after a step Nah cannot read, or past a candidate an
/// earlier step wrote bytes into without stating them, certifies nothing
/// either: the command is judged as an unsearched PATH leaves it, as it is
/// typed alone.
///
/// A candidate this plan wrote, created, linked, moved, deleted or changed
/// the mode of before the launch is a possible launch itself, and so is the
/// program a later entry runs past it or past an entry the host did not
/// answer (`unobserved`), uncertified. The unobserved entry alone keeps the
/// basename model from applying unless the model opts in; after a step Nah
/// cannot read it is an entry in doubt, judged by name. A search that
/// finds nothing, past absent entries, ones the host says cannot execute and
/// ones the plan may have replaced with bytes it cannot name, certifies
/// nothing either and leaves the command as an unsearched PATH does.
///
/// A certified file whose bytes read as source is a script and is analyzed
/// as one. A binary's bytes are not program source, and an unreadable file is
/// not an unrecoverable source: the basename model describes either, with
/// the certified path as its identity.
#[allow(clippy::too_many_arguments)]
fn certified_path_search(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    arg0: ProvenanceRef,
    command: &str,
    candidates: Vec<String>,
    unread_tail: bool,
    shell_text_executable: bool,
    syntax: SearchPathSyntax,
) -> PathSelection {
    use crate::builder::WrittenSource;
    use effinterp_proto::{
        Fact, ObservationOutcome, ObservationQuery, ObservationRefusal, PathKind,
    };
    // Lexical reach: a mutation of the path, a directory above it, or a
    // selection that may contain it.
    let written_at = |builder: &PlanBuilder, path: &str| {
        builder.written_executable_source(path, |resource, path| {
            ctx.nest.source_mutation_may_alias(resource, path)
        })
    };
    let source_purpose = if matches!(syntax, SearchPathSyntax::Windows(_)) {
        SourcePurpose::LaunchedExecutable
    } else {
        SourcePurpose::ExecutableInput
    };
    let unchanged = |builder: &PlanBuilder, path: &str| {
        matches!(written_at(builder, path), WrittenSource::Host)
    };
    let mut proof = vec![arg0];
    let mut searched = std::collections::BTreeSet::new();
    let mut alternative_launch = false;
    // A candidate whose bytes the plan states, or a host file it relinked or
    // changed the mode of: what that launch runs is known, and is judged.
    let mut written_candidate = false;
    let mut unobserved_candidate = false;
    // An entry left which program runs open: see the doc above.
    let mut judged_by_name = false;
    let mut limit_cut = false;
    // A step Nah cannot read may have put a program in any host PATH folder,
    // ahead of the one this search finds or in its place.
    let unread_steps = builder.budget().unread_steps();
    let unread_step_before = unread_steps > 0;
    // Candidates every one of which names an absolute file are the same in
    // any working directory, so another reading of this launch may share
    // the search.
    let shareable = matches!(syntax, SearchPathSyntax::Posix)
        && !unread_tail
        && candidates
            .iter()
            .all(|candidate| syntax.resolve(None, candidate).is_some());
    let site = builder.launch_site(&ctx.arg_antecedents(0));
    let shareable = shareable && !site.is_empty();
    if shareable
        && let Some(shared) = builder.budget().find_shared_path_search(|search| {
            (search.site == site
                && search.command == command
                && search.candidates == candidates
                && search.shell_text_executable == shell_text_executable
                && search.unread_steps == unread_steps
                && builder.plan_reads_as_at(&search.mark))
            .then(|| {
                (
                    search.entry.clone(),
                    search.path.clone(),
                    search.observations.clone(),
                )
            })
        })
    {
        let (entry, path, observations) = shared;
        let mut proof = vec![arg0];
        proof.extend(observations);
        let certified = CertifiedPath {
            entry,
            path,
            certificate: builder.node(
                ProvenanceKind::ModelApplication {
                    model: PATH_SEARCH_MODEL.to_string(),
                },
                &proof,
            ),
        };
        return PathSelection {
            outcome: None,
            certified: Some(certified),
            judged_by_name: false,
            limit_cut: false,
            search_path_unreadable: false,
        };
    }
    let mut unstated_program = false;
    let mut prefetched_through = 0;
    for (index, candidate) in candidates.iter().enumerate() {
        // An absolute directory needs no cwd; a relative one needs a known one.
        let Some(path) = syntax.resolve(ctx.runtime_cwd, candidate) else {
            if !judged_by_name {
                unresolved_search(
                    builder,
                    &proof,
                    candidate,
                    "relative to an unknown cwd",
                    None,
                );
                judged_by_name = true;
                alternative_launch = true;
            }
            continue;
        };
        let search_key = if matches!(syntax, SearchPathSyntax::Windows(_)) {
            path.to_ascii_lowercase()
        } else {
            path.clone()
        };
        if !searched.insert(search_key) {
            continue;
        }
        let mut observe_candidate = |builder: &PlanBuilder, requested: &str| {
            if matches!(syntax, SearchPathSyntax::Windows(_))
                && index >= prefetched_through
                && requested == path
            {
                let folder = path.rsplit_once('/').map(|(folder, _)| folder);
                // Batch only consecutive names from this folder. The existing
                // per-candidate walk below still decides what is written, stale,
                // missing, or selected, and records only the facts it uses.
                let batch = candidates[index..]
                    .iter()
                    .map_while(|candidate| {
                        let candidate = syntax.resolve(ctx.runtime_cwd, candidate)?;
                        match (folder, candidate.rsplit_once('/')) {
                            (Some(folder), Some((parent, _)))
                                if folder.eq_ignore_ascii_case(parent) =>
                            {
                                Some(candidate)
                            }
                            _ => None,
                        }
                    })
                    .take(crate::MAX_PATH_CANDIDATES_PER_BATCH)
                    .collect::<Vec<_>>();
                prefetched_through = index + batch.len();
                builder.budget().prefetch_path_candidates(&batch);
            }
            builder.budget().observe_path(requested)
        };
        // The host predates this write. Analyze the bytes the plan produced,
        // only when its mode permits execution. A new non-executable file is
        // skipped by PATH search; its bytes must not hide the later program.
        let extension_selects = syntax.extension_selects_file(&path);
        let bash_permissions =
            matches!(syntax, SearchPathSyntax::Windows(WindowsSearchShell::Bash));
        if let Some(alternatives) = builder.created_source_alternatives(&path) {
            use crate::builder::CreatedSourceAlternatives;
            let provenance = match &alternatives {
                CreatedSourceAlternatives::Bounded { provenance, .. }
                | CreatedSourceAlternatives::Unbounded(provenance) => provenance,
            };
            proof.extend(provenance.iter().copied());
            let mut may_execute = matches!(
                alternatives,
                CreatedSourceAlternatives::Bounded {
                    incomplete: true,
                    ..
                } | CreatedSourceAlternatives::Unbounded(_)
            );
            builder.for_created_source_target(&path, &alternatives, |builder, target| {
                let Some(target) = target else {
                    if matches!(alternatives, CreatedSourceAlternatives::Unbounded(_)) {
                        // Judge the named launch of the unbounded link itself
                        // so its process and read effects carry the bound.
                        possible_launch(
                            builder,
                            ctx,
                            arg0,
                            command,
                            &path,
                            Some(&path),
                            &proof,
                            shell_text_executable,
                            source_purpose,
                        );
                    }
                    return;
                };
                let mut mode_proof = Vec::new();
                let mode = builder
                    .written_executable_mode(target, &mut mode_proof)
                    .unwrap_or_else(|| {
                        let outcome = observe_candidate(builder, target);
                        mode_proof.push(builder.node(
                            ProvenanceKind::HostObservation {
                                query: ObservationQuery::Path {
                                    path: target.to_string(),
                                },
                                outcome: outcome.clone(),
                            },
                            &[arg0],
                        ));
                        match outcome {
                            ObservationOutcome::Path(fact) if fact.kind == PathKind::Missing => {
                                (!bash_permissions).then_some(false)
                            }
                            ObservationOutcome::Path(fact) => fact.executable,
                            _ => None,
                        }
                    });
                proof.extend(mode_proof);
                if mode != Some(false) || extension_selects {
                    may_execute = true;
                    possible_launch(
                        builder,
                        ctx,
                        arg0,
                        command,
                        target,
                        None,
                        &proof,
                        shell_text_executable,
                        source_purpose,
                    );
                }
            });
            if may_execute {
                unresolved_search(builder, &proof, &path, "changed before the lookup", None);
                alternative_launch = true;
                written_candidate = true;
                unstated_program = true;
            }
            continue;
        }
        let alias = builder.created_alias_path(&path);
        let relinked = alias.is_some();
        // A chain the kernel fails with ELOOP holds no bytes the plan knows;
        // the candidate stays relinked, so its spelling's bytes are only one
        // possible launch.
        let source_path = alias.map_or_else(
            || path.clone(),
            |(target, provenance)| {
                proof.extend(provenance);
                target.unwrap_or_else(|| path.clone())
            },
        );
        let written = written_at(builder, &source_path);
        // The plan may delete, move, relink or rewrite this candidate, or
        // change its mode, before the lookup. Which candidate then runs is
        // unknown: this one stays a possible launch, from the bytes it holds
        // now, and every later candidate is one too.
        let changed = match &written {
            WrittenSource::Host => {
                relinked
                    || builder
                        .written_executable_mode(&source_path, &mut Vec::new())
                        .is_some()
            }
            WrittenSource::Exact { .. }
            | WrittenSource::Appended { .. }
            | WrittenSource::Copied { .. }
            | WrittenSource::Conditional { .. } => false,
            WrittenSource::JsonFields(_)
            | WrittenSource::BackgroundPid(..)
            | WrittenSource::Stale { .. }
            | WrittenSource::Ambiguous => true,
        };
        if changed {
            unresolved_search(builder, &proof, &path, "changed before the lookup", None);
            // A host entry the plan only relinked or changed the mode of runs
            // as it stands now: as a script when its bytes are source, else
            // as the program its basename model describes. An entry an earlier
            // step named and wrote bytes the walk cannot state into (a
            // download, a decode) runs those bytes, as a launch by its path
            // would: the possible launch reads and executes the file there
            // (`cmd /c "certutil -decode p.b64 p.cmd && p.cmd"`).
            let program = match written {
                WrittenSource::Host => match observe_candidate(builder, &path) {
                    ObservationOutcome::Path(fact)
                        if fact.executable == Some(true)
                            || extension_selects && fact.kind == PathKind::File =>
                    {
                        match fact.followed {
                            Fact::Known(target) => Some(target.path),
                            Fact::Unavailable(_) => Some(fact.entry),
                        }
                    }
                    _ => None,
                }
                .filter(|_| {
                    !matches!(
                        ctx.nest.observe_source_search(
                            builder,
                            &[(crate::SourceNamespace::Host, path.clone())],
                            source_purpose,
                        ),
                        crate::nest::SourceSearchObservation::Found { bytes, .. }
                            if std::str::from_utf8(&bytes).is_ok()
                    )
                }),
                WrittenSource::Stale {
                    named_path: Some(ref written),
                    ..
                } => Some(written.clone()),
                _ => None,
            };
            possible_launch(
                builder,
                ctx,
                arg0,
                command,
                &path,
                program.as_deref(),
                &proof,
                shell_text_executable,
                source_purpose,
            );
            alternative_launch = true;
            // Bytes an earlier step may have replaced with ones the walk
            // cannot name, as an install or a script does, are no evidence
            // that another program runs: the spelled one still may.
            written_candidate |= matches!(written, WrittenSource::Host);
            // Bytes an earlier step wrote without stating them may be a
            // program of this name: a later entry is not certainly what runs.
            unstated_program |= builder
                .unstated_bytes_written_at(&source_path, |resource, path| {
                    ctx.nest.source_mutation_may_alias(resource, path)
                });
            continue;
        }
        let conditional = matches!(written, WrittenSource::Conditional { .. });
        if matches!(
            written,
            WrittenSource::Exact { .. }
                | WrittenSource::Appended { .. }
                | WrittenSource::Copied { .. }
                | WrittenSource::Conditional { .. }
        ) {
            let mode = if extension_selects {
                Some(true)
            } else {
                builder
                    .written_executable_mode(&source_path, &mut proof)
                    .unwrap_or_else(|| {
                        let outcome = observe_candidate(builder, &source_path);
                        proof.push(builder.node(
                            ProvenanceKind::HostObservation {
                                query: ObservationQuery::Path {
                                    path: source_path.clone(),
                                },
                                outcome: outcome.clone(),
                            },
                            &[arg0],
                        ));
                        match outcome {
                            ObservationOutcome::Path(fact) if fact.kind == PathKind::Missing => {
                                (!bash_permissions).then_some(false)
                            }
                            ObservationOutcome::Path(fact) => fact.executable,
                            _ => None,
                        }
                    })
            };
            let mode = if conditional && mode == Some(true) {
                None
            } else {
                mode
            };
            // A file this plan wrote runs only if the write left it
            // executable, and even then it is one possible launch: the bytes
            // it holds and every later candidate are judged alike, without
            // claiming that either is the search's certain identity.
            match mode {
                Some(false) => continue,
                None => unresolved_search(
                    builder,
                    &proof,
                    &path,
                    "written executable mode unresolved",
                    None,
                ),
                Some(true) => unresolved_search(builder, &proof, &path, "stale", None),
            }
            possible_launch(
                builder,
                ctx,
                arg0,
                command,
                &path,
                None,
                &proof,
                shell_text_executable,
                source_purpose,
            );
            alternative_launch = true;
            written_candidate = true;
            continue;
        }
        let outcome = if unchanged(builder, &path) {
            observe_candidate(builder, &path)
        } else {
            ObservationOutcome::Refused(ObservationRefusal::Stale)
        };
        // Past the first entry in doubt, the command is judged by its name
        // whatever a later unanswered entry holds.
        if judged_by_name
            && matches!(
                outcome,
                ObservationOutcome::Refused(_) | ObservationOutcome::Listing(_)
            )
        {
            continue;
        }
        let node = builder.node(
            ProvenanceKind::HostObservation {
                query: ObservationQuery::Path { path: path.clone() },
                outcome: outcome.clone(),
            },
            &[arg0],
        );
        proof.push(node);
        let identity = match &outcome {
            ObservationOutcome::Path(fact) if fact.kind == PathKind::Missing => continue,
            ObservationOutcome::Refused(refusal) => {
                let limit = match refusal {
                    ObservationRefusal::Limit { limit } => Some(limit.clone()),
                    _ => None,
                };
                limit_cut |= limit.is_some();
                unresolved_search(builder, &proof, &path, refusal.code(), limit);
                alternative_launch = true;
                // This entry may be absent or non-executable. Keep the
                // program a later entry can run without certifying the
                // original search through this unobserved candidate. After a
                // step Nah cannot read, which leaves every entry stale, the
                // entry is in doubt like any other unanswered one, and the
                // command is judged by its name; a folder that may be the
                // call's own (`may_be_call_search_folder`) stays an
                // unresolved identity, whose changes undo nothing.
                let unresolved_entry = match refusal {
                    ObservationRefusal::Unobserved => {
                        !unread_step_before || may_be_call_search_folder(ctx, &path, syntax)
                    }
                    ObservationRefusal::Stale => {
                        unread_step_before && may_be_call_search_folder(ctx, &path, syntax)
                    }
                    _ => false,
                };
                if unresolved_entry {
                    unobserved_candidate = true;
                } else {
                    judged_by_name = true;
                }
                continue;
            }
            // A listing never answers a path query.
            ObservationOutcome::Listing(_) => {
                unresolved_search(
                    builder,
                    &proof,
                    &path,
                    ObservationRefusal::Invalid.code(),
                    None,
                );
                judged_by_name = true;
                alternative_launch = true;
                continue;
            }
            // Only a link has a final component to follow; any other file is
            // its own entry, as `follow_final_link` reads it.
            ObservationOutcome::Path(fact) => match (
                &fact.followed,
                fact.executable.or(extension_selects.then_some(true)),
            ) {
                (Fact::Known(target), Some(true)) if target.kind == Fact::Known(PathKind::File) => {
                    Some(target.path.clone())
                }
                (Fact::Unavailable(_), Some(true)) if fact.kind == PathKind::File => {
                    Some(fact.entry.clone())
                }
                _ => None,
            },
        };
        let Some(identity) = identity else {
            unresolved_search(
                builder,
                &proof,
                &path,
                "not an observed executable file",
                None,
            );
            // The native Windows observer cannot read Git Bash's POSIX
            // execute mode. Keep the possible script launch rather than
            // treating an existing file as absent from the search.
            if bash_permissions
                && matches!(&outcome, ObservationOutcome::Path(fact)
                if fact.executable.is_none() && (fact.kind == PathKind::File
                    || matches!(&fact.followed, Fact::Known(target) if target.kind == Fact::Known(PathKind::File))))
            {
                possible_launch(
                    builder,
                    ctx,
                    arg0,
                    command,
                    &path,
                    None,
                    &proof,
                    shell_text_executable,
                    source_purpose,
                );
            }
            // A shell's search passes over an entry it cannot execute: a file
            // without execute permission, or what is not a file at all, such
            // as a directory, whose executability the host is not asked.
            // Keep the program a later entry runs, as for an unobserved
            // entry, without certifying the search through this one.
            if !matches!(&outcome, ObservationOutcome::Path(fact) if fact.executable == Some(false)
            || match &fact.followed {
                Fact::Known(target) => matches!(target.kind, Fact::Known(kind) if kind != PathKind::File),
                Fact::Unavailable(_) => !matches!(fact.kind, PathKind::File | PathKind::Symlink),
            }) {
                judged_by_name = true;
            }
            alternative_launch = true;
            continue;
        };
        if !unchanged(builder, &identity) {
            let replaced = written_at(builder, &identity);
            unresolved_search(
                builder,
                &proof,
                &identity,
                "changed before the lookup",
                None,
            );
            possible_launch(
                builder,
                ctx,
                arg0,
                command,
                &path,
                None,
                &proof,
                shell_text_executable,
                source_purpose,
            );
            alternative_launch = true;
            written_candidate |= !matches!(
                replaced,
                WrittenSource::JsonFields(_)
                    | WrittenSource::BackgroundPid(..)
                    | WrittenSource::Stale { .. }
                    | WrittenSource::Ambiguous
            );
            continue;
        }
        // After a step Nah cannot read, the program found in a host PATH
        // folder is not certainly what runs: the step may have put another
        // in an earlier folder, or in this one. The command is judged as
        // typed alone, where PATH goes unsearched: by its name, with every
        // reading of it (GNU and BSD options alike), with its effects as
        // certain as they are there, and with no gap of its own, since the
        // unread step already records one. A folder the call itself puts on
        // PATH is the call's own definition, and decides.
        let uncertified = !judged_by_name
            && (unstated_program
                || unread_step_before && !call_set_search_folder(ctx, &path, syntax));
        let certificate = if alternative_launch {
            arg0
        } else {
            builder.node(
                ProvenanceKind::ModelApplication {
                    model: PATH_SEARCH_MODEL.to_string(),
                },
                &proof,
            )
        };
        let script = matches!(
            ctx.nest.observe_source_search(
                builder,
                &[(crate::SourceNamespace::Host, path.clone())],
                source_purpose,
            ),
            crate::nest::SourceSearchObservation::Found { bytes, .. }
                if std::str::from_utf8(&bytes).is_ok()
        );
        // This entry runs only if no entry in doubt does. Its script is one
        // possible launch, and a binary is the program the name spells,
        // judged by name below as the command typed alone.
        if judged_by_name || uncertified {
            if script {
                possible_launch(
                    builder,
                    ctx,
                    arg0,
                    command,
                    &path,
                    None,
                    &proof,
                    shell_text_executable,
                    source_purpose,
                );
            }
            if uncertified {
                return PathSelection {
                    outcome: None,
                    certified: None,
                    judged_by_name: false,
                    limit_cut: false,
                    search_path_unreadable: false,
                };
            }
            break;
        }
        let outcome = script.then(|| {
            runtime_searched_source(
                builder,
                ctx,
                certificate,
                command,
                vec![path.clone()],
                ExecutionInputRole::ExplicitInvocation,
                ExecutionPhase::Main,
                ExecutionSelector::SearchPath,
                if matches!(syntax, SearchPathSyntax::Windows(WindowsSearchShell::Bash))
                    && shell_text_executable
                {
                    RuntimeSourceLanguage::ShellExecutable
                } else {
                    RuntimeSourceLanguage::Executable
                },
                true,
            )
        });
        if alternative_launch {
            // An unanswered earlier entry can still select the spelled
            // program. Keep that possibility when its model can describe it.
            let unresolved = unobserved_candidate
                && ctx
                    .nest
                    .catalog
                    .find(command)
                    .is_some_and(|model| model.keeps_unanswered_path_candidate(ctx));
            if outcome.is_none() {
                let archive_find = forwarding_archive_paths(builder, ctx, command, &identity);
                let homebrew_tar = command == "tar"
                    && ctx.os_dialect(builder) == effinterp_proto::OsDialect::Macos
                    && effinterp_proto::homebrew_gnu_tar_prefix(&path).is_some();
                if unresolved || archive_find || homebrew_tar {
                    if homebrew_tar {
                        let observed = builder.node(
                            ProvenanceKind::ModelApplication {
                                model: effinterp_proto::PATH_CANDIDATE_MODEL.into(),
                            },
                            &proof,
                        );
                        proof.push(observed);
                    }
                    possible_launch(
                        builder,
                        ctx,
                        arg0,
                        command,
                        &path,
                        Some(&identity),
                        &proof,
                        shell_text_executable,
                        source_purpose,
                    );
                } else {
                    let mut argv = ctx.argv.to_vec();
                    argv[0] = Word::literal(identity);
                    ctx.nest_exec(builder, &argv, ctx.cwd, ctx.argv_provenance, &proof);
                }
            }
            return PathSelection {
                outcome: Some(if unresolved {
                    RuntimeSourceOutcome::Boundary
                } else {
                    RuntimeSourceOutcome::Selected
                }),
                certified: None,
                judged_by_name: false,
                limit_cut: false,
                search_path_unreadable: false,
            };
        }
        if shareable
            && outcome.is_none()
            && let Some(mark) = builder.plan_reading_mark()
        {
            builder.budget().share_path_search(SharedPathSearch {
                site: site.clone(),
                command: command.to_string(),
                candidates: candidates.clone(),
                shell_text_executable,
                unread_steps,
                mark,
                entry: path.clone(),
                path: identity.clone(),
                observations: proof[1..].to_vec(),
            });
        }
        return PathSelection {
            outcome,
            certified: Some(CertifiedPath {
                entry: path,
                path: identity,
                certificate,
            }),
            judged_by_name: false,
            limit_cut: false,
            search_path_unreadable: false,
        };
    }
    if unread_tail && !judged_by_name {
        unread_search_path(builder, ctx, command);
        judged_by_name = true;
    }
    PathSelection {
        // A search that met only absent entries, ones the host says cannot
        // execute, and ones an earlier step may have replaced with bytes the
        // walk cannot name found nothing certain. That is no evidence the
        // call runs another program: the PATH observed is not certainly the
        // one the call runs with, and an earlier step may install the
        // program. The command is judged by the name it spells, as an
        // unsearched PATH leaves it, beside each possible launch, so its
        // verdict turns neither on what this host has nor on an earlier
        // step Nah cannot follow. A search with an entry in doubt is judged
        // by name too, whatever candidate it judged on the way.
        outcome: if judged_by_name {
            None
        } else if written_candidate {
            Some(RuntimeSourceOutcome::Selected)
        } else if unobserved_candidate {
            Some(RuntimeSourceOutcome::Boundary)
        } else {
            None
        },
        certified: None,
        judged_by_name,
        limit_cut,
        search_path_unreadable: false,
    }
}

/// Analyze a PATH candidate that may or may not be what the search runs, as
/// one possible launch at this depth rather than a child of the earlier
/// candidates: its source at `path`, or the binary `program` names through
/// its basename model. Either is read under `source_purpose`, the purpose
/// the search reads sources under. The usual source, execution and
/// observation budgets still bound every alternative.
#[allow(clippy::too_many_arguments)]
fn possible_launch(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    arg0: ProvenanceRef,
    command: &str,
    path: &str,
    program: Option<&str>,
    proof: &[ProvenanceRef],
    shell_text_executable: bool,
    source_purpose: SourcePurpose,
) {
    let mut condition = Condition::from_source(
        path,
        effinterp_proto::ByteSpan {
            start: 0,
            end: path.len() as u32,
        },
        effinterp_proto::ConditionKind::Branch,
        0,
        2,
        true,
        false,
    );
    if let Condition::Atom { atom } = &mut condition {
        atom.origin.ordinal = builder.current_execution().0;
    }
    builder.push_condition(condition);
    if let Some(program) = program {
        let archive_find = forwarding_archive_paths(builder, ctx, command, program);
        let stdout_from = builder.stdout_path_record_count();
        let mut argv = ctx.argv.to_vec();
        argv[0] = Word::literal(program);
        // The relaunch spells the candidate's path only to run its basename
        // model at that path. A script there is still one this search
        // selects: it is read as the search reads it, as a certified lookup
        // of the same candidate reads it, never under the wider admission of
        // an explicit launch. Reading it that way walked a script the search
        // may not read (Homebrew's `brew` under a prefix outside the trusted
        // directories) beside the model on every possible launch.
        builder
            .budget()
            .mark_relaunched_path_candidate(Some((program.to_string(), source_purpose)));
        ctx.nest_exec(builder, &argv, ctx.cwd, ctx.argv_provenance, proof);
        builder.budget().mark_relaunched_path_candidate(None);
        if archive_find {
            builder.forward_possible_stdout_paths(stdout_from);
        }
    } else {
        runtime_searched_source(
            builder,
            ctx,
            arg0,
            command,
            vec![path.to_string()],
            ExecutionInputRole::ExplicitInvocation,
            ExecutionPhase::Main,
            ExecutionSelector::SearchPath,
            if shell_text_executable {
                RuntimeSourceLanguage::ShellExecutable
            } else {
                RuntimeSourceLanguage::Executable
            },
            true,
        );
    }
    builder.pop_condition();
}

fn forwarding_archive_paths(
    builder: &PlanBuilder,
    ctx: &InvocationCtx<'_>,
    command: &str,
    executable: &str,
) -> bool {
    command == "find"
        && crate::models::archive_find_executable(executable, ctx.os_dialect(builder))
        && matches!(
            builder.stdout_paths_consumer,
            Some(crate::models::PrintedPathConsumer::Tar)
        )
}

fn unresolved_search(
    builder: &mut PlanBuilder,
    proof: &[ProvenanceRef],
    candidate: &str,
    cause: &str,
    limit: Option<String>,
) {
    builder.boundary_with_coverage(
        Boundary {
            reason: BoundaryReason::OBSERVATION_UNAVAILABLE,
            class: if limit.is_some() {
                BoundaryClass::Limit
            } else {
                BoundaryClass::Unresolved
            },
            scope: BoundaryScope::Invocation,
            domains: vec![Domain::new("process")],
            affected_resource: None,
            callee: None,
            provenance: proof.to_vec(),
            limit,
            detail: Some(format!(
                "executable identity unresolved: PATH candidate {candidate}: {cause}"
            )),
        },
        CoverageLevel::Partial,
    );
}

/// Whether the folder holding a PATH candidate may be one the call put on
/// PATH: it is not among the host's own PATH folders, or the host's PATH is
/// unknown, where a literal PATH can only be the call's. The reading that
/// keeps a candidate's identity unresolved, beside `call_set_search_folder`,
/// the one that certifies.
fn may_be_call_search_folder(
    ctx: &InvocationCtx<'_>,
    candidate: &str,
    syntax: SearchPathSyntax,
) -> bool {
    ctx.nest
        .host_environment_context()
        .is_none_or(|context| !context.env.contains_key("PATH"))
        || call_set_search_folder(ctx, candidate, syntax)
}

/// Whether the folder holding a PATH candidate is one the call put on PATH
/// rather than one of the host's own PATH folders. Without the host's PATH
/// every folder counts as the host's.
fn call_set_search_folder(
    ctx: &InvocationCtx<'_>,
    candidate: &str,
    syntax: SearchPathSyntax,
) -> bool {
    let Some(host_path) = ctx
        .nest
        .host_environment_context()
        .and_then(|context| context.env.get("PATH"))
    else {
        return false;
    };
    let folder = candidate.rsplit_once('/').map_or("", |(folder, _)| folder);
    if matches!(syntax, SearchPathSyntax::Windows(_)) {
        !syntax
            .candidates(host_path, ".path-entry.exe", "", true, usize::MAX)
            .iter()
            .any(|path| {
                syntax.resolve(ctx.runtime_cwd, path).is_none_or(|path| {
                    path.rsplit_once('/')
                        .is_some_and(|(directory, _)| directory.eq_ignore_ascii_case(folder))
                })
            })
    } else {
        !host_path.split(':').any(|entry| {
            entry.trim_end_matches('/') == folder || entry.is_empty() && folder.is_empty()
        })
    }
}

/// The leading PATH entries a call spells ahead of a part Nah cannot read,
/// as in `PATH="/opt/tool/bin:$PATH"` after an unread sourced file. `None`
/// when the value starts with the unread part.
fn leading_search_entries(path: &ResourceExpr, syntax: SearchPathSyntax) -> Option<String> {
    let ResourceExpr::Join { parts } = path else {
        return None;
    };
    let Some(ResourceExpr::Literal { value }) = parts.first() else {
        return None;
    };
    let directories = syntax.directories(value);
    (directories.len() > 1).then(|| {
        let last = directories.last().expect("a split always has one entry");
        value[..value.len() - last.len() - 1].to_string()
    })
}

/// Record that the PATH `command` is searched on holds entries this
/// analysis cannot read, unless a step Nah cannot read came before: that
/// step records the doubt itself, and a gap on this launch would read as
/// doubt about the program its name spells, which is judged as typed alone
/// (`Plan::boundary_doubts_execution`).
fn unread_search_path(builder: &mut PlanBuilder, ctx: &InvocationCtx<'_>, command: &str) {
    if builder.budget().unread_steps() > 0 {
        return;
    }
    runtime_unobserved_input(
        builder,
        ctx,
        command,
        ExecutionInputRole::ExplicitInvocation,
        ExecutionPhase::Main,
        ExecutionSelector::SearchPath,
        ExecutionInputReason::Ambiguous,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Engine, ObservationBudget, ObservationResolver, SourceRefusal, SourceRequest,
        SourceResolver, SourceResponse, UnavailableReason,
    };
    use effinterp_proto::{
        Fact, HostContext, ObservationOutcome, ObservationQuery, ObservationRefusal, OsDialect,
        PathFact, PathKind, PathTarget, ResourceIdentity, Subject,
    };
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    #[test]
    fn path_search_candidates_follow_the_launchers_path_syntax() {
        let path = r"C:\Windows\System32;D:\Tools";
        let extensions = ".CMD;.EXE;.COM";
        let candidates = |shell| {
            SearchPathSyntax::Windows(shell).candidates(path, "Demo", extensions, true, usize::MAX)
        };
        assert_eq!(
            candidates(WindowsSearchShell::Cmd),
            [
                "Demo.CMD",
                "Demo.EXE",
                "Demo.COM",
                r"C:\Windows\System32\Demo.CMD",
                r"C:\Windows\System32\Demo.EXE",
                r"C:\Windows\System32\Demo.COM",
                r"D:\Tools\Demo.CMD",
                r"D:\Tools\Demo.EXE",
                r"D:\Tools\Demo.COM",
            ]
        );
        assert_eq!(
            SearchPathSyntax::Windows(WindowsSearchShell::Cmd).candidates(
                path,
                "Demo",
                extensions,
                false,
                usize::MAX
            ),
            candidates(WindowsSearchShell::Cmd)[3..]
        );
        assert_eq!(
            candidates(WindowsSearchShell::PowerShell),
            [
                r"C:\Windows\System32\Demo.ps1",
                r"C:\Windows\System32\Demo.CMD",
                r"C:\Windows\System32\Demo.EXE",
                r"C:\Windows\System32\Demo.COM",
                r"D:\Tools\Demo.ps1",
                r"D:\Tools\Demo.CMD",
                r"D:\Tools\Demo.EXE",
                r"D:\Tools\Demo.COM",
            ]
        );
        assert_eq!(
            candidates(WindowsSearchShell::Bash),
            [
                r"C:\Windows\System32\Demo",
                r"C:\Windows\System32\Demo.exe",
                r"D:\Tools\Demo",
                r"D:\Tools\Demo.exe",
            ]
        );
        assert_eq!(
            candidates(WindowsSearchShell::Direct),
            [r"C:\Windows\System32\Demo.exe", r"D:\Tools\Demo.exe"]
        );
        assert_eq!(
            SearchPathSyntax::Windows(WindowsSearchShell::Bash).candidates(
                "/c/Tools:/d/More",
                "Demo",
                extensions,
                true,
                usize::MAX,
            ),
            [
                r"C:/Tools\Demo",
                r"C:/Tools\Demo.exe",
                r"D:/More\Demo",
                r"D:/More\Demo.exe"
            ]
        );
        assert_eq!(
            SearchPathSyntax::Posix.candidates(
                "/usr/bin::relative:/bin",
                "Demo",
                extensions,
                true,
                usize::MAX
            ),
            ["/usr/bin/Demo", "Demo", "relative/Demo", "/bin/Demo"]
        );
    }

    // A Windows observer knows the file and its identity, but supplies no
    // Unix execute bit. Only the shell's search order selects the file.
    struct WindowsPathFacts {
        files: Vec<String>,
        requests: Mutex<Vec<String>>,
    }

    impl ObservationResolver for WindowsPathFacts {
        fn observe(&self, query: &ObservationQuery, _: ObservationBudget) -> ObservationOutcome {
            let ObservationQuery::Path { path } = query else {
                return ObservationOutcome::Refused(ObservationRefusal::Invalid);
            };
            self.requests.lock().unwrap().push(path.clone());
            let file = self
                .files
                .iter()
                .find(|file| file.eq_ignore_ascii_case(path));
            ObservationOutcome::Path(PathFact {
                entry: path.clone(),
                kind: if file.is_some() {
                    PathKind::File
                } else {
                    PathKind::Missing
                },
                followed: file.map_or(Fact::Unavailable(ObservationRefusal::Unobserved), |file| {
                    Fact::Known(PathTarget {
                        path: file.clone(),
                        kind: Fact::Known(PathKind::File),
                    })
                }),
                link_text: None,
                executable: None,
                folds_case: Some(true),
            })
        }
    }

    struct WindowsScriptSources;

    impl SourceResolver for WindowsScriptSources {
        fn siblings(&self, _: &str) -> Option<Vec<String>> {
            None
        }

        fn resolve(&self, request: SourceRequest<'_>) -> SourceResponse {
            let path = request.path.to_ascii_lowercase();
            if path == "d:/tools/demotool" {
                SourceResponse::Source(b"#!/bin/sh\nprintf ok".to_vec())
            } else if path == "d:/tools/demotool.cmd" {
                assert_eq!(request.purpose, SourcePurpose::LaunchedExecutable);
                SourceResponse::Source(b"@echo off".to_vec())
            } else if path == "d:/tools/npm.cmd" {
                SourceResponse::Source(b"echo checked>batch-marker.txt".to_vec())
            } else if path == "d:/tools/demotool.ps1" {
                assert_eq!(request.purpose, SourcePurpose::LaunchedExecutable);
                SourceResponse::Source(b"Write-Output 'ok'".to_vec())
            } else {
                SourceResponse::Refused(SourceRefusal::Unavailable(UnavailableReason::Missing))
            }
        }
    }

    #[test]
    fn batch_launcher_model_keeps_the_cmd_script() {
        for (language, source) in [
            ("powershell", r#"& "D:\Tools\npm.CMD" publish"#),
            ("powershell", "npm.cmd publish"),
            ("cmd", "npm.cmd publish"),
        ] {
            let subject = Subject::Source {
                language: language.into(),
                dialect: None,
                source: source.into(),
                cwd: Some(r"C:\Work".into()),
                context: HostContext {
                    os_dialect: OsDialect::Windows,
                    env: BTreeMap::from([
                        ("PATH".into(), r"D:\Tools".into()),
                        ("PATHEXT".into(), ".CMD;.EXE".into()),
                    ]),
                    ..Default::default()
                },
            };
            let observations = Arc::new(WindowsPathFacts {
                files: vec!["D:/Tools/npm.cmd".into()],
                requests: Mutex::new(Vec::new()),
            });
            let plan = Engine::new()
                .analyze_with_observations(
                    &subject,
                    None,
                    Some(&WindowsScriptSources),
                    Some(observations),
                )
                .unwrap();
            effinterp_proto::validate_plan(&plan).unwrap();
            assert!(
                plan.execution_graph.nodes.iter().any(|node| matches!(&node.subject,
                    Subject::Source { language, source, .. } if language == "cmd" && source.contains("batch-marker")
                )),
                "{language}: {source}",
            );
            assert!(
                plan.effects
                    .iter()
                    .any(|effect| effect.operation.0 == "artifact.publish_request"),
                "{language}: {source}",
            );
            assert!(
                plan.effects.iter().any(|effect| matches!(&effect.resource,
                    ResourceExpr::Concrete { identity: ResourceIdentity::FsPath { path } }
                        if effect.operation.0 == "filesystem.write" && path == "C:/Work/batch-marker.txt"
                )),
                "{language}: {source}",
            );
        }
    }

    #[test]
    fn windows_batch_launchers_do_not_establish_binary_model_behavior() {
        for (source, selected) in [
            ("ls.CMD", None),
            ("ls.bat", None),
            ("cargo.cmd test", None),
            ("pytest.cmd", None),
            ("ls", Some("D:/Tools/ls.cmd")),
        ] {
            let context = HostContext {
                os_dialect: OsDialect::Windows,
                env: selected.map_or_else(BTreeMap::new, |_| {
                    BTreeMap::from([
                        ("PATH".into(), r"D:\Tools".into()),
                        ("PATHEXT".into(), ".CMD;.EXE".into()),
                    ])
                }),
                ..Default::default()
            };
            let cwd = Some(r"C:\Work".into());
            let subject = if selected.is_some() {
                Subject::Source {
                    language: "cmd".into(),
                    dialect: None,
                    source: source.into(),
                    cwd,
                    context,
                }
            } else {
                Subject::Shell {
                    source: source.into(),
                    cwd,
                    context,
                }
            };
            let facts = selected.map(|path| {
                Arc::new(WindowsPathFacts {
                    files: vec![path.into()],
                    requests: Mutex::new(Vec::new()),
                }) as Arc<dyn ObservationResolver>
            });
            let plan = Engine::new()
                .analyze_with_observations(&subject, None, None, facts)
                .unwrap();
            effinterp_proto::validate_plan(&plan).unwrap();
            let launch = plan
                .effects
                .iter()
                .find(|effect| effect.operation.as_str() == "process.exec")
                .unwrap_or_else(|| panic!("missing process launch for {source}"));
            assert!(
                !launch.attributes.contains_key("environment_output"),
                "{source}"
            );
            if let Some(expected) = selected {
                assert!(matches!(
                    &launch.resource,
                    ResourceExpr::Concrete {
                        identity: ResourceIdentity::Process { path: Some(path), .. }
                    } if path == expected
                ));
            }
            assert!(
                !plan
                    .effects
                    .iter()
                    .any(|effect| effect.operation.as_str() == "process.code_execution"),
                "{source}",
            );
        }
    }

    // A realistic native PATH has many extension candidates in each
    // folder. The lookup must establish the winner without consuming one
    // request per missing extension or saturating the observation budget.
    #[test]
    fn native_windows_path_search_observes_extensions_by_folder() {
        let path = (0..15)
            .map(|index| format!(r"C:\Tools{index}"))
            .collect::<Vec<_>>()
            .join(";");
        let selected = "C:/Tools10/demotool.exe";
        for language in ["cmd", "powershell"] {
            let subject = Subject::Source {
                language: language.into(),
                dialect: None,
                source: "DemoTool".into(),
                cwd: Some(r"C:\Work".into()),
                context: HostContext {
                    os_dialect: OsDialect::Windows,
                    env: BTreeMap::from([
                        ("PATH".into(), path.clone()),
                        (
                            "PATHEXT".into(),
                            ".COM;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC;.EXE".into(),
                        ),
                    ]),
                    ..Default::default()
                },
            };
            let facts = Arc::new(WindowsPathFacts {
                files: vec![selected.into()],
                requests: Mutex::new(Vec::new()),
            });
            let limits = crate::AnalysisLimits {
                max_observation_requests: 16,
                ..Default::default()
            };
            let plan = Engine::with_limits(limits.to_map())
                .unwrap()
                .analyze_with_observations(&subject, None, None, Some(facts.clone()))
                .unwrap();
            assert!(plan.effects.iter().any(|effect| matches!(&effect.resource,
                ResourceExpr::Concrete { identity: ResourceIdentity::Process { path: Some(path), .. } } if path == selected
            )), "{language}: {plan:?}");
            assert!(
                facts.requests.lock().unwrap().len() > 64,
                "{language}: each folder has multiple candidates"
            );
            assert!(
                !plan
                    .boundaries
                    .iter()
                    .any(|boundary| boundary.limit.as_deref() == Some("max_observation_requests"))
            );
            effinterp_proto::validate_plan(&plan).unwrap();
        }
    }

    // Git Bash's inherited host PATH may be native, while a prefix the
    // script creates is POSIX. The new folder's script must still be read.
    #[test]
    fn git_bash_path_prefix_keeps_a_written_script_in_search_order() {
        for prefix in ["bin", "$PWD/bin"] {
            let source = format!(
                "mkdir -p bin; printf '#!/bin/sh\\nprintf ok\\n' > bin/tool; chmod +x bin/tool; PATH=\"{prefix}:$PATH\" tool"
            );
            let subject = Subject::Shell {
                source,
                cwd: Some(r"C:\Work".into()),
                context: HostContext {
                    os_dialect: OsDialect::Windows,
                    env: BTreeMap::from([("PATH".into(), r"C:\Windows\System32;D:\Tools".into())]),
                    ..Default::default()
                },
            };
            let facts = Arc::new(WindowsPathFacts {
                files: Vec::new(),
                requests: Mutex::new(Vec::new()),
            });
            let plan = Engine::new()
                .analyze_with_observations(&subject, None, None, Some(facts))
                .unwrap();
            assert!(plan.execution_graph.nodes.iter().any(|node| matches!(&node.subject,
                Subject::Shell { source, .. } if source.starts_with("#!/bin/sh") && source.contains("printf ok")
            )), "{prefix}: {plan:?}");
            effinterp_proto::validate_plan(&plan).unwrap();
        }
    }

    #[test]
    fn git_bash_keeps_an_extensionless_script_when_its_execute_mode_is_unknown() {
        let subject = Subject::Shell {
            source: "DemoTool".into(),
            cwd: Some(r"C:\Work".into()),
            context: HostContext {
                os_dialect: OsDialect::Windows,
                env: BTreeMap::from([("PATH".into(), r"D:\Tools".into())]),
                ..Default::default()
            },
        };
        let facts = Arc::new(WindowsPathFacts {
            files: vec!["D:/Tools/demotool".into()],
            requests: Mutex::new(Vec::new()),
        });
        let plan = Engine::new()
            .analyze_with_observations(&subject, None, Some(&WindowsScriptSources), Some(facts))
            .unwrap();
        assert!(
            plan.execution_graph
                .nodes
                .iter()
                .any(|node| matches!(&node.subject,
                    Subject::Shell { source, .. } if source.starts_with("#!/bin/sh")
                ))
        );
        effinterp_proto::validate_plan(&plan).unwrap();
    }

    #[test]
    fn native_windows_shell_search_respects_known_and_unknown_locations() {
        for (language, source) in [
            ("cmd", r"cd /d D:\Tools & DemoTool"),
            ("powershell", r"Set-Location D:\Tools; DemoTool"),
        ] {
            let subject = Subject::Source {
                language: language.into(),
                dialect: None,
                source: source.into(),
                cwd: Some(r"C:\Work".into()),
                context: HostContext {
                    os_dialect: OsDialect::Windows,
                    env: BTreeMap::from([
                        ("PATH".into(), ".".into()),
                        ("PATHEXT".into(), ".EXE".into()),
                    ]),
                    ..Default::default()
                },
            };
            let facts = Arc::new(WindowsPathFacts {
                files: vec![
                    "D:/Tools/demotool.exe".into(),
                    "C:/Work/demotool.exe".into(),
                ],
                requests: Mutex::new(Vec::new()),
            });
            let plan = Engine::new()
                .analyze_with_observations(&subject, None, None, Some(facts))
                .unwrap();
            let selected = plan
                .effects
                .iter()
                .find_map(|effect| match &effect.resource {
                    ResourceExpr::Concrete {
                        identity:
                            ResourceIdentity::Process {
                                executable, path, ..
                            },
                    } if executable.eq_ignore_ascii_case("DemoTool") => path.as_deref(),
                    _ => None,
                });
            // cmd tracks the literal directory change; PowerShell only knows
            // that the location changed and must not use the old location.
            assert_eq!(
                selected,
                (language == "cmd").then_some("D:/Tools/demotool.exe"),
                "{language}"
            );
        }
    }

    #[test]
    fn windows_shell_search_certifies_the_mixed_case_file_in_search_order() {
        for (language, expected) in [
            ("cmd", "D:/Tools/demotool.CMD"),
            ("powershell", "D:/Tools/demotool.ps1"),
            ("bash", "D:/Tools/demotool.exe"),
            ("exec", "D:/Tools/demotool.exe"),
        ] {
            let context = HostContext {
                os_dialect: OsDialect::Windows,
                env: BTreeMap::from([
                    ("PATH".into(), r"C:\Empty;D:\Tools".into()),
                    ("PATHEXT".into(), ".CMD;.EXE".into()),
                ]),
                ..HostContext::default()
            };
            let cwd = Some(r"C:\Work".to_string());
            let subject = match language {
                "bash" => Subject::Shell {
                    source: "DemoTool".into(),
                    cwd,
                    context,
                },
                "exec" => Subject::Exec {
                    argv: vec!["DemoTool".into()],
                    cwd,
                    context,
                },
                _ => Subject::Source {
                    language: language.into(),
                    dialect: None,
                    source: "DemoTool".into(),
                    cwd,
                    context,
                },
            };
            let facts = Arc::new(WindowsPathFacts {
                files: [
                    "D:/Tools/demotool.CMD",
                    "D:/Tools/demotool.exe",
                    "D:/Tools/demotool.ps1",
                ]
                .map(str::to_owned)
                .to_vec(),
                requests: Mutex::new(Vec::new()),
            });
            let plan = Engine::new()
                .analyze_with_observations(
                    &subject,
                    None,
                    Some(&WindowsScriptSources),
                    Some(facts.clone()),
                )
                .unwrap();
            effinterp_proto::validate_plan(&plan).unwrap();
            assert!(plan.effects.iter().any(|effect| matches!(
                &effect.resource,
                ResourceExpr::Concrete { identity: ResourceIdentity::Process { path: Some(path), .. } } if path == expected
            )), "{language}: {plan:?}");
            if matches!(language, "cmd" | "powershell") {
                assert!(plan.execution_graph.nodes.iter().any(|node| matches!(&node.subject,
                    Subject::Source { language: selected, source, .. } if selected == language && source != "DemoTool"
                )), "{language}: the selected script was not analyzed");
            }
            let requests = facts.requests.lock().unwrap();
            assert!(
                requests.iter().any(|path| path.starts_with("C:/Empty/")),
                "{language}: {requests:?}"
            );
            assert!(
                requests
                    .iter()
                    .any(|path| path.eq_ignore_ascii_case(expected)),
                "{language}: {requests:?}"
            );
        }
    }
}
