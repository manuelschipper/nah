use crate::value::unresolved_resource;
use crate::word::{Word, WordPart};
use effinterp_proto::{
    ContainerStorage, Fact, HostContext, ObservationOutcome, OsDialect, PathKind, PathPlatform,
    ResourceExpr, ResourceIdentity, ToolPathExpansion,
};

/// Whether a filesystem resource still carries the ambient cwd parameter.
pub(crate) fn fs_resource_uses_cwd(resource: &ResourceExpr) -> bool {
    match resource {
        ResourceExpr::Parameter { name } => name == "cwd",
        ResourceExpr::Property { base, .. } => fs_resource_uses_cwd(base),
        ResourceExpr::Join { parts } => parts.iter().any(fs_resource_uses_cwd),
        ResourceExpr::Union { alternatives } => alternatives.iter().any(fs_resource_uses_cwd),
        _ => false,
    }
}

pub(crate) fn fs_word_uses_cwd(word: &Word, platform: PathPlatform) -> bool {
    match word.parts.first() {
        Some(WordPart::Literal(text)) => !text.starts_with('/'),
        Some(WordPart::Glob(pattern)) => {
            fs_glob_anchoring(pattern, platform) == PathAnchoring::Relative
        }
        Some(WordPart::Union(alternatives)) => alternatives
            .iter()
            .any(|word| fs_word_uses_cwd(word, platform)),
        _ => false,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PathAnchoring {
    Anchored,
    Relative,
    DriveRelative,
}

pub(crate) fn path_platform(base: Option<&str>) -> PathPlatform {
    if base.is_some_and(|path| {
        effinterp_proto::is_absolute_path(path, PathPlatform::Windows)
            && !effinterp_proto::is_absolute_path(path, PathPlatform::Posix)
    }) {
        PathPlatform::Windows
    } else {
        PathPlatform::Posix
    }
}

/// Whether a resolved path is anchored on the platform its own spelling names:
/// `/…` on POSIX, or a drive root such as `C:/…` on Windows.
pub(crate) fn is_absolute(path: &str) -> bool {
    effinterp_proto::is_absolute_path(path, path_platform(Some(path)))
}

pub(crate) fn normalize_cwd(path: &str) -> String {
    effinterp_proto::normalize_path(path, path_platform(Some(path)))
}

fn resource_path_platform(cwd: Option<&ResourceExpr>) -> PathPlatform {
    path_platform(cwd.and_then(|cwd| match cwd {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => Some(path.as_str()),
        _ => None,
    }))
}

fn path_anchoring(path: &str, platform: PathPlatform) -> PathAnchoring {
    if effinterp_proto::is_absolute_path(path, platform) {
        return PathAnchoring::Anchored;
    }
    if platform == PathPlatform::Windows {
        // Classify the canonical prefix produced by the proto normalizer so
        // drive spelling and separator handling keep one owner.
        let normalized = effinterp_proto::normalize_path(path, platform);
        let drive_qualified = normalized.as_bytes().get(1) == Some(&b':');
        if drive_qualified {
            return if normalized.len() == 2 {
                PathAnchoring::Anchored
            } else {
                PathAnchoring::DriveRelative
            };
        }
    }
    PathAnchoring::Relative
}

/// Git Bash mounts each drive of a Windows host at its letter, so `/c/Users`
/// there is `C:/Users`. Every other path is returned as written.
pub(crate) fn drive_mount_path(path: &str, platform: PathPlatform) -> std::borrow::Cow<'_, str> {
    let mount = path
        .strip_prefix('/')
        .filter(|_| platform == PathPlatform::Windows)
        .and_then(|rest| rest.split_once('/').or(Some((rest, ""))))
        .filter(|(drive, _)| drive.len() == 1 && drive.as_bytes()[0].is_ascii_alphabetic());
    match mount {
        Some((drive, rest)) => format!("{}:/{rest}", drive.to_ascii_uppercase()).into(),
        None => path.into(),
    }
}

pub(crate) fn directory_change_uses_cwd(path: &str, platform: PathPlatform) -> bool {
    path_anchoring(path, platform) == PathAnchoring::Relative
}

fn filesystem_path(path: &str, cwd: Option<ResourceExpr>, platform: PathPlatform) -> ResourceExpr {
    let spelled = match (&cwd, path_anchoring(path, platform)) {
        (_, PathAnchoring::Anchored) => Some(path.to_string()),
        (
            Some(ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path: cwd },
            }),
            PathAnchoring::Relative,
        ) => Some(format!("{}/{path}", cwd.trim_end_matches('/'))),
        _ => None,
    };
    if let Some(spelled) = spelled.filter(|spelled| keeps_process_link_spelling(spelled, platform))
    {
        return ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path: spelled },
        };
    }
    match path_anchoring(path, platform) {
        PathAnchoring::Anchored => ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath {
                path: effinterp_proto::normalize_path(&drive_mount_path(path, platform), platform),
            },
        },
        PathAnchoring::DriveRelative => unresolved_resource("filesystem"),
        PathAnchoring::Relative => match cwd {
            Some(ResourceExpr::Union { alternatives }) if directory_alternatives(&alternatives) => {
                ResourceExpr::Union {
                    alternatives: alternatives
                        .into_iter()
                        .map(|base| effinterp_proto::filesystem_path(path, Some(base), platform))
                        .collect(),
                }
            }
            cwd => effinterp_proto::filesystem_path(path, cwd, platform),
        },
    }
}

/// Whether a joined path keeps its spelling instead of its lexical
/// collapse: a `..` that climbs out of a per-process link
/// (`/proc/self/cwd/..`) reaches the link target's parent, which the
/// collapse would lose. The effect builder and the source resolver walk it
/// where the host has `/proc` (`crate::process_paths`); elsewhere a later
/// normalization collapses it.
fn keeps_process_link_spelling(spelled: &str, platform: PathPlatform) -> bool {
    platform == PathPlatform::Posix
        && spelled.starts_with('/')
        && crate::process_paths::climbs_process_link(spelled)
}

/// Resolve a command operand to a filesystem resource expression. A relative
/// operand with an unknown cwd stays symbolic: `join(<cwd>, operand)`.
pub(crate) fn resolve_fs_path(operand: &str, cwd: Option<&str>) -> ResourceExpr {
    let platform = path_platform(cwd);
    let cwd = cwd.map(|cwd| ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath {
            path: effinterp_proto::normalize_path(cwd, platform),
        },
    });
    filesystem_path(operand, cwd, platform)
}

/// Resolve a command operand against a cwd expression that may be symbolic.
pub(crate) fn resolve_fs_path_with_cwd(operand: &str, cwd: Option<ResourceExpr>) -> ResourceExpr {
    let platform = resource_path_platform(cwd.as_ref());
    filesystem_path(operand, cwd, platform)
}

/// Recover a textual filesystem operand after its environment values were
/// bound. A leading empty literal marks concatenation rather than path joining.
pub(crate) fn bound_fs_text(resource: &ResourceExpr) -> Option<String> {
    match resource {
        ResourceExpr::Literal { value } => Some(value.clone()),
        ResourceExpr::Join { parts } if matches!(parts.first(), Some(ResourceExpr::Literal { value }) if value.is_empty()) =>
        {
            let mut text = String::new();
            for part in &parts[1..] {
                let ResourceExpr::Literal { value } = part else {
                    return None;
                };
                text.push_str(value);
            }
            Some(text)
        }
        _ => None,
    }
}

/// Resolve a literal symlink target in the directory that owns the link,
/// collapsing its `..` components lexically. That is the kernel's answer
/// only where no component a `..` cancels is a link; the engine's own
/// reading of a link the call made resolves its spelling through the
/// host's links instead (`models::common::link_target_resource`), and this
/// lexical form serves the plan-only readers that have no host to ask.
pub(crate) fn resolve_symlink_target(target: &str, link: &ResourceExpr) -> Option<ResourceExpr> {
    if target.starts_with('/') {
        return Some(resolve_fs_path(target, None));
    }
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path },
    } = link
    else {
        return None;
    };
    Some(resolve_fs_path(target, Some(&parent_dir(path))))
}

/// A tool resource and the host observations used to resolve it.
pub(crate) struct ToolPath {
    pub resource: ResourceExpr,
    /// Host environment variables consulted when expanding a leading home prefix.
    pub env_reads: Vec<&'static str>,
    /// Host environment variables whose observed values bound the home prefix.
    pub bound_envs: Vec<&'static str>,
    /// Host path observations consulted while resolving the home prefix (for
    /// example Hermes's `{HERMES_HOME}/home` directory check).
    pub path_observations: Vec<(String, ObservationOutcome)>,
    /// Named user whose passwd home is required for POSIX `~user` expansion.
    pub unresolved_user: Option<String>,
}

impl ToolPath {
    fn literal(resource: ResourceExpr) -> Self {
        Self {
            resource,
            env_reads: Vec::new(),
            bound_envs: Vec::new(),
            path_observations: Vec::new(),
            unresolved_user: None,
        }
    }
}

/// Resolve a native file-tool operand according to the runtime's
/// [`ToolPathExpansion`] mode on `context`. Variable syntax such as `%VAR%`
/// and `$env:VAR` is never expanded (none of the supported runtimes expand it
/// in native file tools); only leading home prefixes are expanded where the
/// runtime does so.
pub(crate) fn resolve_literal_tool_path(
    operand: &str,
    cwd: Option<&str>,
    context: Option<&HostContext>,
    observe_path: &mut dyn FnMut(&str) -> ObservationOutcome,
) -> ToolPath {
    let platform = path_platform(cwd);
    if let Some(expanded) = expand_tool_home(operand, cwd, platform, context, observe_path) {
        return expanded;
    }
    ToolPath::literal(typed_tool_resource(resolve_fs_word(
        &crate::word::Word::literal(operand),
        cwd,
    )))
}

pub(crate) fn resolve_literal_tool_path_under_root(
    operand: &str,
    root: &str,
    cwd: Option<&str>,
    context: Option<&HostContext>,
    observe_path: &mut dyn FnMut(&str) -> ObservationOutcome,
) -> ToolPath {
    let platform = path_platform(cwd);
    if let Some(expanded) = expand_tool_home(operand, cwd, platform, context, observe_path) {
        return expanded;
    }
    let root = resolve_literal_tool_path(root, cwd, context, observe_path);
    ToolPath {
        resource: typed_tool_resource(resolve_fs_word_with_cwd(
            &crate::word::Word::literal(operand),
            Some(root.resource),
        )),
        env_reads: root.env_reads,
        bound_envs: root.bound_envs,
        path_observations: root.path_observations,
        unresolved_user: root.unresolved_user,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EnvState<'a> {
    Set(&'a str),
    Unset,
    Unknown,
}

fn env_state<'a>(context: Option<&'a HostContext>, name: &str) -> EnvState<'a> {
    if let Some(value) = context.and_then(|ctx| ctx.env.get(name)) {
        EnvState::Set(value.as_str())
    } else if context.is_some_and(|ctx| ctx.env_unset.contains(name)) {
        EnvState::Unset
    } else {
        EnvState::Unknown
    }
}

fn literal_tool_resource(operand: &str, cwd: Option<&str>) -> ResourceExpr {
    typed_tool_resource(resolve_fs_word(&crate::word::Word::literal(operand), cwd))
}

fn normalize_openclaw_home(value: &str) -> Option<&str> {
    let trimmed = value.trim();
    (!trimmed.is_empty() && trimmed != "undefined" && trimmed != "null").then_some(trimmed)
}

fn unresolved_env_resource(env_name: &str, tail: &str, windows: bool) -> ResourceExpr {
    if tail.is_empty() {
        typed_tool_resource(ResourceExpr::Environment {
            name: env_name.to_owned(),
        })
    } else {
        let tail_text = if windows {
            tail.replace('\\', "/")
        } else {
            tail.to_owned()
        };
        typed_tool_resource(ResourceExpr::Join {
            parts: vec![
                ResourceExpr::Environment {
                    name: env_name.to_owned(),
                },
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path: tail_text },
                },
            ],
        })
    }
}

fn expand_tool_home(
    operand: &str,
    cwd: Option<&str>,
    platform: PathPlatform,
    context: Option<&HostContext>,
    observe_path: &mut dyn FnMut(&str) -> ObservationOutcome,
) -> Option<ToolPath> {
    let expansion = context.map_or(ToolPathExpansion::Literal, |ctx| ctx.tool_path_expansion);
    if expansion.is_literal() {
        return None;
    }
    let rest = operand.strip_prefix('~')?;
    let windows = platform == PathPlatform::Windows
        || context.is_some_and(|ctx| ctx.os_dialect == OsDialect::Windows);
    let target_platform = if windows {
        PathPlatform::Windows
    } else {
        platform
    };
    let cwd_expr = cwd.map(|cwd| ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath {
            path: effinterp_proto::normalize_path(cwd, target_platform),
        },
    });

    if expansion == ToolPathExpansion::TildeHermes {
        return expand_hermes_tool_home(
            operand,
            rest,
            cwd,
            cwd_expr,
            windows,
            target_platform,
            context,
            observe_path,
        );
    }

    let accepts_backslash = windows
        && matches!(
            expansion,
            ToolPathExpansion::TildeNative | ToolPathExpansion::TildeNativeHomeFirst
        );
    if !(rest.is_empty() || rest.starts_with('/') || (accepts_backslash && rest.starts_with('\\')))
    {
        return None;
    }

    // Node/Bun `os.homedir()` (`uv_os_homedir`) reads `USERPROFILE` on Windows
    // and otherwise falls back to `GetUserProfileDirectoryW`, never `HOME`.
    // OpenClaw's `resolveOsHomeDir` checks `HOME` before `USERPROFILE` on all
    // platforms and ignores empty/"undefined"/"null" strings. Emit the full
    // candidate set on every round so observation converges in one pass.
    let (candidates, openclaw_filter): (&[&'static str], bool) = match expansion {
        ToolPathExpansion::TildeSlash | ToolPathExpansion::TildeNative => {
            if windows {
                (&["USERPROFILE"], false)
            } else {
                (&["HOME"], false)
            }
        }
        ToolPathExpansion::TildeNativeHomeFirst => (&["HOME", "USERPROFILE"], true),
        ToolPathExpansion::Literal | ToolPathExpansion::TildeHermes => unreachable!(),
    };
    let env_reads = candidates.to_vec();

    for name in candidates {
        match env_state(context, name) {
            EnvState::Set(raw) => {
                let home = if openclaw_filter {
                    normalize_openclaw_home(raw)
                } else {
                    (!raw.is_empty()).then_some(raw)
                };
                if let Some(home) = home {
                    let expanded = join_home_tail(home, rest);
                    return Some(ToolPath {
                        resource: typed_tool_resource(filesystem_path(
                            &expanded,
                            cwd_expr,
                            target_platform,
                        )),
                        env_reads,
                        bound_envs: vec![*name],
                        path_observations: Vec::new(),
                        unresolved_user: None,
                    });
                }
            }
            EnvState::Unset => continue,
            EnvState::Unknown => {
                return Some(ToolPath {
                    resource: unresolved_env_resource(name, rest, windows),
                    env_reads,
                    bound_envs: Vec::new(),
                    path_observations: Vec::new(),
                    unresolved_user: None,
                });
            }
        }
    }

    Some(ToolPath {
        resource: unresolved_resource("filesystem"),
        env_reads,
        bound_envs: Vec::new(),
        path_observations: Vec::new(),
        unresolved_user: None,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HermesHomeMode {
    Auto,
    Profile,
    Real,
}

fn parse_hermes_home_mode(raw: Option<&str>) -> HermesHomeMode {
    let trimmed = raw.unwrap_or("").trim().to_ascii_lowercase();
    match trimmed.as_str() {
        "profile" | "isolated" | "profile_home" | "profile-home" => HermesHomeMode::Profile,
        "real" | "host" | "user" | "real_home" | "real-home" => HermesHomeMode::Real,
        _ => HermesHomeMode::Auto,
    }
}

enum ResolvedHome {
    Resolved(String, Vec<&'static str>),
    Literal,
    Unresolved,
}

#[allow(clippy::too_many_arguments)]
fn expand_hermes_tool_home(
    operand: &str,
    rest: &str,
    cwd: Option<&str>,
    cwd_expr: Option<ResourceExpr>,
    windows: bool,
    target_platform: PathPlatform,
    context: Option<&HostContext>,
    observe_path: &mut dyn FnMut(&str) -> ObservationOutcome,
) -> Option<ToolPath> {
    // Hermes `workspace_paths.py::_expand_tilde`:
    // - Only exact `~` and `~/...` consult `get_subprocess_home()`.
    // - `~\...` (Windows) and `~user` go straight to Python `os.path.expanduser`.
    let is_slash_tilde = rest.is_empty() || rest.starts_with('/');
    let is_win_backslash_tilde = windows && rest.starts_with('\\');
    let (user, tail) = if is_slash_tilde || is_win_backslash_tilde {
        (None, rest)
    } else {
        let split = if windows {
            rest.find(['/', '\\'])
        } else {
            rest.find('/')
        };
        let (user, tail) = match split {
            Some(index) => (&rest[..index], &rest[index..]),
            None => (rest, ""),
        };
        if user.is_empty() {
            return None;
        }
        (Some(user), tail)
    };

    if let Some(user) = user
        && !windows
    {
        if let Some(home) = context.and_then(|ctx| ctx.user_homes.get(user)) {
            let expanded = join_home_tail(home, tail);
            return Some(ToolPath::literal(typed_tool_resource(filesystem_path(
                &expanded,
                cwd_expr,
                target_platform,
            ))));
        }
        if context.is_some_and(|ctx| ctx.absent_users.contains(user)) {
            return None;
        }
        return Some(ToolPath {
            resource: unresolved_resource("filesystem"),
            env_reads: Vec::new(),
            bound_envs: Vec::new(),
            path_observations: Vec::new(),
            unresolved_user: Some(user.to_owned()),
        });
    }

    let env_reads: Vec<&'static str> = if is_slash_tilde {
        if windows {
            vec![
                "TERMINAL_HOME_MODE",
                "HERMES_HOME",
                "HERMES_REAL_HOME",
                "HOME",
                "USERPROFILE",
                "HOMEDRIVE",
                "HOMEPATH",
            ]
        } else {
            vec![
                "TERMINAL_HOME_MODE",
                "HERMES_HOME",
                "HERMES_REAL_HOME",
                "HOME",
            ]
        }
    } else if user.is_some() {
        vec!["USERPROFILE", "HOMEDRIVE", "HOMEPATH", "USERNAME"]
    } else {
        vec!["USERPROFILE", "HOMEDRIVE", "HOMEPATH"]
    };

    let mut path_observations = Vec::new();

    if is_slash_tilde {
        match hermes_subprocess_home(
            cwd,
            windows,
            target_platform,
            context,
            observe_path,
            &mut path_observations,
        ) {
            HermesSubprocessHome::Home(home, bound_envs) => {
                let expanded = join_home_tail(&home, tail);
                return Some(ToolPath {
                    resource: typed_tool_resource(filesystem_path(
                        &expanded,
                        cwd_expr,
                        target_platform,
                    )),
                    env_reads,
                    bound_envs,
                    path_observations,
                    unresolved_user: None,
                });
            }
            HermesSubprocessHome::Unresolved => {
                let primary = if windows { "USERPROFILE" } else { "HOME" };
                let resource = if env_state(context, primary) == EnvState::Unknown {
                    unresolved_env_resource(primary, tail, windows)
                } else {
                    unresolved_resource("filesystem")
                };
                return Some(ToolPath {
                    resource,
                    env_reads,
                    bound_envs: Vec::new(),
                    path_observations,
                    unresolved_user: None,
                });
            }
            HermesSubprocessHome::FallbackToExpanduser => {}
        }
    }

    let resolved = if windows {
        python_ntpath_expanduser_home(user, context)
    } else {
        python_posix_expanduser_home(context)
    };

    match resolved {
        ResolvedHome::Resolved(home, bound_envs) => {
            let expanded = join_home_tail(&home, tail);
            Some(ToolPath {
                resource: typed_tool_resource(filesystem_path(
                    &expanded,
                    cwd_expr,
                    target_platform,
                )),
                env_reads,
                bound_envs,
                path_observations,
                unresolved_user: None,
            })
        }
        ResolvedHome::Literal => Some(ToolPath {
            resource: literal_tool_resource(operand, cwd),
            env_reads,
            bound_envs: Vec::new(),
            path_observations,
            unresolved_user: None,
        }),
        ResolvedHome::Unresolved => {
            let primary = if windows { "USERPROFILE" } else { "HOME" };
            let resource = if user.is_none() && env_state(context, primary) == EnvState::Unknown {
                unresolved_env_resource(primary, tail, windows)
            } else {
                unresolved_resource("filesystem")
            };
            Some(ToolPath {
                resource,
                env_reads,
                bound_envs: Vec::new(),
                path_observations,
                unresolved_user: None,
            })
        }
    }
}

enum HermesSubprocessHome {
    Home(String, Vec<&'static str>),
    FallbackToExpanduser,
    Unresolved,
}

enum ProfileHomeStatus {
    Absent,
    Candidate(String),
    Unknown,
}

fn hermes_subprocess_home(
    cwd: Option<&str>,
    windows: bool,
    target_platform: PathPlatform,
    context: Option<&HostContext>,
    observe_path: &mut dyn FnMut(&str) -> ObservationOutcome,
    path_observations: &mut Vec<(String, ObservationOutcome)>,
) -> HermesSubprocessHome {
    let mode_state = env_state(context, "TERMINAL_HOME_MODE");
    let hermes_home_state = env_state(context, "HERMES_HOME");
    let real_home_env_state = env_state(context, "HERMES_REAL_HOME");
    let home_state = env_state(context, "HOME");
    if matches!(
        (
            mode_state,
            hermes_home_state,
            real_home_env_state,
            home_state
        ),
        (EnvState::Unknown, _, _, _)
            | (_, EnvState::Unknown, _, _)
            | (_, _, EnvState::Unknown, _)
            | (_, _, _, EnvState::Unknown)
    ) {
        return HermesSubprocessHome::Unresolved;
    }

    let mode = match mode_state {
        EnvState::Set(raw) => parse_hermes_home_mode(Some(raw)),
        EnvState::Unset => HermesHomeMode::Auto,
        EnvState::Unknown => unreachable!(),
    };

    let profile_candidate = match hermes_home_state {
        EnvState::Set(raw) if !raw.is_empty() => {
            hermes_profile_home_candidate(raw, cwd, windows, target_platform, context)
        }
        EnvState::Set(_) | EnvState::Unset => ProfileHomeStatus::Absent,
        EnvState::Unknown => unreachable!(),
    };

    let mut observed_profile_dir: Option<Option<bool>> = None;
    let mut profile_dir_exists = |candidate: &str| -> Option<bool> {
        if let Some(cached) = observed_profile_dir {
            return cached;
        }
        let outcome = observe_path(candidate);
        let is_dir = match &outcome {
            ObservationOutcome::Path(fact) => match fact.kind {
                PathKind::Directory => Some(true),
                PathKind::Symlink => match &fact.followed {
                    Fact::Known(target) => match target.kind {
                        Fact::Known(kind) => Some(kind == PathKind::Directory),
                        Fact::Unavailable(_) => None,
                    },
                    Fact::Unavailable(_) => None,
                },
                PathKind::Missing | PathKind::File | PathKind::Fifo | PathKind::Other => {
                    Some(false)
                }
            },
            ObservationOutcome::Refused(_) | ObservationOutcome::Listing(_) => None,
        };
        path_observations.push((candidate.to_owned(), outcome));
        observed_profile_dir = Some(is_dir);
        is_dir
    };

    if mode == HermesHomeMode::Profile {
        return match profile_candidate {
            ProfileHomeStatus::Absent => HermesSubprocessHome::FallbackToExpanduser,
            ProfileHomeStatus::Unknown => HermesSubprocessHome::Unresolved,
            ProfileHomeStatus::Candidate(candidate) => match profile_dir_exists(&candidate) {
                Some(true) => {
                    HermesSubprocessHome::Home(candidate, vec!["TERMINAL_HOME_MODE", "HERMES_HOME"])
                }
                Some(false) => HermesSubprocessHome::FallbackToExpanduser,
                None => HermesSubprocessHome::Unresolved,
            },
        };
    }

    let current_home = match home_state {
        EnvState::Set(raw) => raw.trim(),
        EnvState::Unset => "",
        EnvState::Unknown => unreachable!(),
    };
    let norm_current = normalize_comparable_home(current_home, cwd, windows, target_platform);

    // In `auto` mode on a host (not a container), Hermes leaves `HOME` alone
    // whenever `HOME` is non-empty and does not point at the existing profile
    // home directory.
    if mode == HermesHomeMode::Auto && !current_home.is_empty() {
        let current_is_profile = match &profile_candidate {
            ProfileHomeStatus::Absent => Some(false),
            ProfileHomeStatus::Unknown => None,
            ProfileHomeStatus::Candidate(candidate) => {
                let norm_profile =
                    normalize_comparable_home(candidate, cwd, windows, target_platform);
                if norm_current == norm_profile {
                    profile_dir_exists(candidate)
                } else {
                    Some(false)
                }
            }
        };
        match current_is_profile {
            Some(false) => return HermesSubprocessHome::FallbackToExpanduser,
            Some(true) => {}
            None => return HermesSubprocessHome::Unresolved,
        }
    }

    // Collect `get_real_home` candidates in Hermes's trust order:
    // `HERMES_REAL_HOME`, `HOME`, (Windows: `USERPROFILE`, `HOMEDRIVE`+`HOMEPATH`).
    let mut candidates: Vec<(String, Vec<&'static str>)> = Vec::new();
    if let EnvState::Set(raw) = real_home_env_state {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            candidates.push((trimmed.to_owned(), vec!["HERMES_REAL_HOME"]));
        }
    }
    if !current_home.is_empty() {
        candidates.push((current_home.to_owned(), vec!["HOME"]));
    }
    if windows {
        match env_state(context, "USERPROFILE") {
            EnvState::Set(raw) => {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    candidates.push((trimmed.to_owned(), vec!["USERPROFILE"]));
                }
            }
            EnvState::Unset => {}
            EnvState::Unknown => return HermesSubprocessHome::Unresolved,
        }
        match (
            env_state(context, "HOMEDRIVE"),
            env_state(context, "HOMEPATH"),
        ) {
            (EnvState::Unknown, _) | (_, EnvState::Unknown) => {
                return HermesSubprocessHome::Unresolved;
            }
            (EnvState::Set(drive), EnvState::Set(path))
                if !drive.trim().is_empty() && !path.trim().is_empty() =>
            {
                let joined = ntpath_join(drive.trim(), path.trim());
                candidates.push((joined, vec!["HOMEDRIVE", "HOMEPATH"]));
            }
            // Match `os.path.expanduser("~")` fallback inside `_iter_real_home_candidates`
            // when `HOMEPATH` is set without `HOMEDRIVE`.
            (EnvState::Unset | EnvState::Set(_), EnvState::Set(path))
                if !path.trim().is_empty() =>
            {
                candidates.push((path.trim().to_owned(), vec!["HOMEPATH"]));
            }
            _ => {}
        }
    }

    let norm_profile = match &profile_candidate {
        ProfileHomeStatus::Candidate(candidate) => Some((
            candidate.as_str(),
            normalize_comparable_home(candidate, cwd, windows, target_platform),
        )),
        ProfileHomeStatus::Absent | ProfileHomeStatus::Unknown => None,
    };

    for (candidate, mut envs) in candidates {
        let norm_candidate = normalize_comparable_home(&candidate, cwd, windows, target_platform);
        let is_profile = match (&profile_candidate, &norm_profile) {
            (ProfileHomeStatus::Absent, _) => Some(false),
            (ProfileHomeStatus::Unknown, _) => None,
            (ProfileHomeStatus::Candidate(_), Some((path, norm))) if *norm == norm_candidate => {
                profile_dir_exists(path)
            }
            (ProfileHomeStatus::Candidate(_), _) => Some(false),
        };
        match is_profile {
            Some(true) => continue,
            Some(false) => {
                if norm_candidate == norm_current {
                    return HermesSubprocessHome::FallbackToExpanduser;
                }
                if mode == HermesHomeMode::Real {
                    envs.push("TERMINAL_HOME_MODE");
                }
                return HermesSubprocessHome::Home(candidate, envs);
            }
            None => return HermesSubprocessHome::Unresolved,
        }
    }

    // No env candidate survived; Hermes falls back to pwd (POSIX) or
    // `tempfile.gettempdir()`, which is outside observed host context.
    HermesSubprocessHome::Unresolved
}

fn hermes_profile_home_candidate(
    raw: &str,
    cwd: Option<&str>,
    windows: bool,
    target_platform: PathPlatform,
    context: Option<&HostContext>,
) -> ProfileHomeStatus {
    // `_expand_hermes_home` expands env vars and `~`. If `HERMES_HOME` carries
    // variable references we cannot resolve them statically here.
    if raw.contains('%') || raw.contains('$') {
        return ProfileHomeStatus::Unknown;
    }
    let expanded = if let Some(rest) = raw.strip_prefix('~') {
        if !(rest.is_empty() || rest.starts_with('/') || (windows && rest.starts_with('\\'))) {
            return ProfileHomeStatus::Unknown;
        }
        let base = if windows {
            python_ntpath_expanduser_home(None, context)
        } else {
            python_posix_expanduser_home(context)
        };
        match base {
            ResolvedHome::Resolved(home, _) => join_home_tail(&home, rest),
            ResolvedHome::Literal => raw.to_owned(),
            ResolvedHome::Unresolved => return ProfileHomeStatus::Unknown,
        }
    } else {
        raw.to_owned()
    };
    let joined = format!("{}/home", expanded.trim_end_matches(['/', '\\']));
    let cwd_expr = cwd.map(|cwd| ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath {
            path: effinterp_proto::normalize_path(cwd, target_platform),
        },
    });
    match filesystem_path(&joined, cwd_expr, target_platform) {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => ProfileHomeStatus::Candidate(path),
        _ => ProfileHomeStatus::Unknown,
    }
}

fn normalize_comparable_home(
    raw: &str,
    cwd: Option<&str>,
    windows: bool,
    target_platform: PathPlatform,
) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let cwd_expr = cwd.map(|cwd| ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath {
            path: effinterp_proto::normalize_path(cwd, target_platform),
        },
    });
    let normalized = match filesystem_path(trimmed, cwd_expr, target_platform) {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => path,
        _ => effinterp_proto::normalize_path(trimmed, target_platform),
    };
    if windows {
        normalized.to_ascii_lowercase()
    } else {
        normalized
    }
}

/// CPython 3.8+ `ntpath.expanduser` rules on Windows:
/// 1. Read `USERPROFILE`; if unset, read `HOMEDRIVE` + `HOMEPATH` (never `HOME`).
///    If both `USERPROFILE` and `HOMEPATH` are unset, return the path unchanged.
/// 2. For `~target_user`: if `target_user == USERNAME`, return `userhome` directly
///    (even when redirected). Otherwise replace the basename with `target_user`
///    only when `USERNAME == basename(userhome)`; if it differs or `USERNAME` is
///    unset, return the path unchanged.
fn python_ntpath_expanduser_home(
    target_user: Option<&str>,
    context: Option<&HostContext>,
) -> ResolvedHome {
    let (userhome, mut bound_envs) = match env_state(context, "USERPROFILE") {
        EnvState::Set(profile) if !profile.is_empty() => (profile.to_owned(), vec!["USERPROFILE"]),
        EnvState::Set(_) | EnvState::Unset => {
            match (
                env_state(context, "HOMEDRIVE"),
                env_state(context, "HOMEPATH"),
            ) {
                (_, EnvState::Unset) => return ResolvedHome::Literal,
                (EnvState::Unknown, _) | (_, EnvState::Unknown) => return ResolvedHome::Unresolved,
                (EnvState::Set(drive), EnvState::Set(homepath)) => (
                    ntpath_join(drive, homepath),
                    if drive.is_empty() {
                        vec!["HOMEPATH"]
                    } else {
                        vec!["HOMEDRIVE", "HOMEPATH"]
                    },
                ),
                (EnvState::Unset, EnvState::Set(homepath)) => {
                    (homepath.to_owned(), vec!["HOMEPATH"])
                }
            }
        }
        EnvState::Unknown => return ResolvedHome::Unresolved,
    };

    let Some(target_user) = target_user else {
        return ResolvedHome::Resolved(userhome, bound_envs);
    };

    let current_user = match env_state(context, "USERNAME") {
        EnvState::Set(user) => {
            bound_envs.push("USERNAME");
            Some(user)
        }
        EnvState::Unset => None,
        EnvState::Unknown => return ResolvedHome::Unresolved,
    };

    if current_user == Some(target_user) {
        return ResolvedHome::Resolved(userhome, bound_envs);
    }

    let (dir, base) = ntpath_split_dir_base(&userhome);
    if !base.is_empty() && current_user == Some(base) {
        ResolvedHome::Resolved(ntpath_join(dir, target_user), bound_envs)
    } else {
        ResolvedHome::Literal
    }
}

fn python_posix_expanduser_home(context: Option<&HostContext>) -> ResolvedHome {
    match env_state(context, "HOME") {
        EnvState::Set(home) if !home.is_empty() => {
            ResolvedHome::Resolved(home.to_owned(), vec!["HOME"])
        }
        EnvState::Set(_) | EnvState::Unset | EnvState::Unknown => ResolvedHome::Unresolved,
    }
}

fn ntpath_join(drive: &str, path: &str) -> String {
    let bytes = path.as_bytes();
    let has_drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    let is_unc = path.starts_with("\\\\") || path.starts_with("//");
    if has_drive || is_unc || drive.is_empty() {
        return path.to_owned();
    }
    if path.starts_with(['\\', '/']) {
        let prefix = drive.trim_end_matches(['\\', '/']);
        format!("{prefix}{path}")
    } else if drive.ends_with(['\\', '/', ':']) {
        format!("{drive}{path}")
    } else {
        format!("{drive}\\{path}")
    }
}

fn ntpath_split_dir_base(path: &str) -> (&str, &str) {
    match path.rfind(['\\', '/']) {
        Some(index) => {
            let dir = &path[..index];
            let dir = if dir.ends_with(':') {
                &path[..=index]
            } else {
                dir
            };
            (dir, &path[index + 1..])
        }
        None => ("", path),
    }
}

fn join_home_tail(home: &str, tail: &str) -> String {
    if tail.is_empty() {
        home.to_owned()
    } else {
        format!("{}{tail}", home.trim_end_matches(['/', '\\']))
    }
}

fn typed_tool_resource(resource: ResourceExpr) -> ResourceExpr {
    if effinterp_proto::resource_domain(&resource) == Some("filesystem") {
        return resource;
    }
    ResourceExpr::Join {
        parts: vec![resource, unresolved_resource("filesystem")],
    }
}

pub(crate) fn resolve_literal_tool_pattern(
    pattern: &str,
    root: Option<&str>,
    cwd: Option<&str>,
    context: Option<&HostContext>,
    observe_path: &mut dyn FnMut(&str) -> ObservationOutcome,
) -> ToolPath {
    let literal = pattern;
    if fs_glob_anchoring(literal, PathPlatform::Posix) == PathAnchoring::Anchored {
        return ToolPath::literal(ResourceExpr::Pattern {
            pattern: effinterp_proto::ResourcePattern::FsPath {
                glob: literal.to_string(),
                narrowing: Default::default(),
            },
        });
    }
    let (base, env_reads, bound_envs, path_observations, unresolved_user) = match root {
        Some(root) => {
            let resolved = resolve_literal_tool_path(root, cwd, context, observe_path);
            (
                resolved.resource,
                resolved.env_reads,
                resolved.bound_envs,
                resolved.path_observations,
                resolved.unresolved_user,
            )
        }
        None => (
            cwd.map(|cwd| resolve_fs_path(cwd, Some(cwd)))
                .unwrap_or_else(|| ResourceExpr::Parameter {
                    name: "cwd".to_string(),
                }),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            None,
        ),
    };
    let resource = match base {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } if is_absolute(&path) => ResourceExpr::Pattern {
            pattern: effinterp_proto::ResourcePattern::FsPath {
                glob: format!(
                    "{}/{literal}",
                    escape_fs_glob_path(path.trim_end_matches('/'))
                ),
                narrowing: Default::default(),
            },
        },
        base => ResourceExpr::Join {
            parts: vec![
                base,
                ResourceExpr::Pattern {
                    pattern: effinterp_proto::ResourcePattern::FsPath {
                        glob: literal.to_string(),
                        narrowing: Default::default(),
                    },
                },
            ],
        },
    };
    ToolPath {
        resource,
        env_reads,
        bound_envs,
        path_observations,
        unresolved_user,
    }
}

/// Resolve a possibly symbolic word to a filesystem resource expression.
/// Fully literal words resolve like plain operands; symbolic words become a
/// join whose literal head (if relative) is still resolved against cwd.
pub(crate) fn resolve_fs_word(word: &crate::word::Word, cwd: Option<&str>) -> ResourceExpr {
    let platform = path_platform(cwd);
    let cwd = cwd.map(|cwd| ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath {
            path: effinterp_proto::normalize_path(cwd, platform),
        },
    });
    resolve_fs_word_with_cwd_on_platform(word, cwd, platform)
}

/// Resolve a word against a cwd that may itself be symbolic.
pub(crate) fn resolve_fs_word_with_cwd(
    word: &crate::word::Word,
    cwd: Option<ResourceExpr>,
) -> ResourceExpr {
    let platform = resource_path_platform(cwd.as_ref());
    resolve_fs_word_with_cwd_on_platform(word, cwd, platform)
}

/// Identity of the file selected by the same shell expansion in the same
/// directory. Byte reads and writes use it to connect content across calls.
pub(crate) fn bound_shell_path(
    word: &crate::word::Word,
    cwd: Option<&ResourceExpr>,
) -> Option<ResourceExpr> {
    use crate::word::{ShellFile, WordPart};
    let shell_expansion = |part: &WordPart| matches!(part, WordPart::Value(ResourceExpr::Property { name, .. }) if name == "shell.expansion");
    let cwd @ ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { .. },
    } = cwd?
    else {
        return None;
    };
    let parts = match word.shell_file.as_deref() {
        Some(ShellFile::Expansion { parts, .. }) => parts,
        _ => &word.parts,
    };
    if !parts.iter().any(shell_expansion)
        || !parts
            .iter()
            .all(|part| shell_expansion(part) || matches!(part, WordPart::Literal(_)))
    {
        return None;
    }
    let parts = std::iter::once(cwd.clone())
        .chain(parts.iter().map(|part| match part {
            WordPart::Literal(value) => ResourceExpr::Literal {
                value: value.clone(),
            },
            WordPart::Value(value) => value.clone(),
            _ => unreachable!(),
        }))
        .collect();
    Some(ResourceExpr::Property {
        base: Box::new(ResourceExpr::Join { parts }),
        name: "shell.path".into(),
    })
}

/// The word `directory/name` a tool builds from a directory and a file name,
/// with each word's unread shell expansions kept, so
/// [`bound_shell_path`] of it names the file the shell spells the same way.
pub(crate) fn joined_path_word(
    directory: &crate::word::Word,
    name: &crate::word::Word,
) -> crate::word::Word {
    use crate::word::{ShellFile, Word, WordPart};
    let parts = |word: &Word| match word.shell_file.as_deref() {
        Some(ShellFile::Expansion { parts, .. }) => parts.clone(),
        _ => word.parts.clone(),
    };
    let directory = parts(directory);
    let separator =
        !matches!(directory.last(), Some(WordPart::Literal(text)) if text.ends_with('/'));
    Word::new(
        directory
            .into_iter()
            .chain(separator.then(|| WordPart::Literal("/".into())))
            .chain(parts(name))
            .collect(),
    )
}

pub(crate) fn resolve_fs_word_with_cwd_on_platform(
    word: &crate::word::Word,
    cwd: Option<ResourceExpr>,
    platform: PathPlatform,
) -> ResourceExpr {
    use crate::word::WordPart;
    // A relative operand names one path in each possible working directory.
    // Preserve symbolic configuration roots as a single derivation.
    if fs_word_uses_cwd(word, platform)
        && let Some(ResourceExpr::Union { alternatives }) = &cwd
        && directory_alternatives(alternatives)
    {
        return ResourceExpr::Union {
            alternatives: alternatives
                .iter()
                .map(|alternative| {
                    resolve_fs_word_with_cwd_on_platform(word, Some(alternative.clone()), platform)
                })
                .collect(),
        };
    }
    if let Some(text) = word.as_literal() {
        return filesystem_path(text, cwd, platform);
    }
    if let [WordPart::Glob(pattern)] = word.parts.as_slice() {
        return filesystem_glob(pattern, cwd, platform);
    }
    if let [WordPart::Union(alternatives)] = word.parts.as_slice() {
        return ResourceExpr::Union {
            alternatives: alternatives
                .iter()
                .map(|word| resolve_fs_word_with_cwd_on_platform(word, cwd.clone(), platform))
                .collect(),
        };
    }
    if let Some(pattern) = printed_segment_pattern(word, platform) {
        return filesystem_glob(&pattern, cwd, platform);
    }
    let mut parts = Vec::new();
    // `basename` prints one path segment, so a word it heads names an entry
    // of the working directory.
    if let Some(WordPart::Value(ResourceExpr::Property { name, .. })) = word.parts.first()
        && name == "basename"
    {
        parts.push(
            cwd.clone()
                .unwrap_or_else(|| ResourceExpr::Parameter { name: "cwd".into() }),
        );
    }
    for (i, part) in word.parts.iter().enumerate() {
        parts.push(match part {
            WordPart::Literal(text) if i == 0 && text.is_empty() => cwd
                .clone()
                .unwrap_or_else(|| ResourceExpr::Parameter { name: "cwd".into() }),
            WordPart::Literal(text)
                if i == 0 && path_anchoring(text, platform) == PathAnchoring::DriveRelative =>
            {
                unresolved_resource("filesystem")
            }
            WordPart::Literal(text)
                if i == 0 && path_anchoring(text, platform) == PathAnchoring::Relative =>
            {
                ResourceExpr::Join {
                    parts: vec![
                        cwd.clone()
                            .unwrap_or_else(|| ResourceExpr::Parameter { name: "cwd".into() }),
                        ResourceExpr::Concrete {
                            identity: ResourceIdentity::FsPath {
                                path: if platform == PathPlatform::Windows {
                                    effinterp_proto::normalize_path(text, platform)
                                } else {
                                    text.clone()
                                },
                            },
                        },
                    ],
                }
            }
            WordPart::Literal(text) if i > 0 && !text.starts_with('/') => ResourceExpr::Literal {
                value: text.clone(),
            },
            WordPart::Literal(text) if i > 0 => ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path: text.clone() },
            },
            WordPart::Literal(text) => ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath {
                    path: if platform == PathPlatform::Windows {
                        effinterp_proto::normalize_path(&drive_mount_path(text, platform), platform)
                    } else {
                        text.clone()
                    },
                },
            },
            WordPart::Glob(pattern) if i == 0 => filesystem_glob(pattern, cwd.clone(), platform),
            WordPart::Glob(pattern) => ResourceExpr::Pattern {
                pattern: effinterp_proto::ResourcePattern::FsPath {
                    glob: pattern.clone(),
                    narrowing: Default::default(),
                },
            },
            WordPart::Union(alternatives) => ResourceExpr::Union {
                alternatives: alternatives
                    .iter()
                    .map(|word| resolve_fs_word_with_cwd_on_platform(word, cwd.clone(), platform))
                    .collect(),
            },
            WordPart::Env(name) => ResourceExpr::Environment { name: name.clone() },
            WordPart::Value(ResourceExpr::Literal { value }) if i == 0 => {
                resolve_fs_word_with_cwd_on_platform(
                    &crate::word::Word::literal(value),
                    cwd.clone(),
                    platform,
                )
            }
            WordPart::Value(ResourceExpr::Union { alternatives }) if i == 0 => {
                // Empty stdout alone names no file. The word expander
                // distributes it through any adjacent text before this.
                let mut alternatives = alternatives
                    .iter()
                    .filter(|value| {
                        !matches!(value, ResourceExpr::Literal { value } if value.is_empty())
                    })
                    .map(|value| {
                        resolve_fs_word_with_cwd_on_platform(
                            &crate::word::Word::new(vec![WordPart::Value(value.clone())]),
                            cwd.clone(),
                            platform,
                        )
                    })
                    .collect::<Vec<_>>();
                if alternatives.len() == 1 {
                    alternatives.pop().unwrap()
                } else {
                    ResourceExpr::Union { alternatives }
                }
            }
            WordPart::Value(ResourceExpr::Property { name, .. })
                if matches!(name.as_str(), "shell.scalar" | "shell.expansion") =>
            {
                unresolved_resource("filesystem")
            }
            WordPart::Value(value) if crate::shell::contains_printed_pattern(value) => {
                unresolved_resource("filesystem")
            }
            WordPart::Value(value) => value.clone(),
            WordPart::Unknown => unresolved_resource("filesystem"),
        });
    }
    if parts.len() == 1 {
        return parts.pop().unwrap();
    }
    ResourceExpr::Join { parts }
}

/// A word holding a printed segment
/// ([`ResourceExpr::printed_segment`]) read as a glob with `*` in its place:
/// the segment has no `/` and no leading `.`, so the glob matches every path
/// the word can name. The rest must be text or a glob, with no `..`
/// component after the segment, which would climb out of the folder the
/// segment names an entry of to where the glob cannot follow.
fn printed_segment_pattern(word: &Word, platform: PathPlatform) -> Option<String> {
    let first = word
        .parts
        .iter()
        .position(|part| matches!(part, WordPart::Value(value) if value.is_printed_segment()))?;
    let pieces = word
        .parts
        .iter()
        .map(|part| match part {
            WordPart::Value(value) if value.is_printed_segment() => Some("*".to_string()),
            WordPart::Literal(text)
            | WordPart::Value(
                ResourceExpr::Literal { value: text }
                | ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path: text },
                },
            ) => Some(escape_fs_glob_path(text)),
            WordPart::Glob(pattern) => Some(pattern.clone()),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()?;
    let tail = pieces[first + 1..].concat();
    let climbs = windows_glob_separators(&tail, platform)
        .split('/')
        .skip(1)
        .any(|component| component == "..");
    let pattern = pieces.concat();
    // On Windows a printed segment at the start could help spell a drive
    // or share. Only read it as one component under an already named root.
    let rooted = platform == PathPlatform::Posix || {
        let prefix = pieces[..first].concat();
        let prefix = shell_glob_path(&prefix, platform);
        prefix.as_bytes().get(1..3) == Some(b":/")
            || prefix.strip_prefix("//").is_some_and(|share| {
                share
                    .split('/')
                    .take(2)
                    .all(|part| !part.is_empty() && !part.contains(['*', '?', '[']))
                    && share.matches('/').take(2).count() == 2
            })
    };
    (rooted && !climbs).then_some(pattern)
}

pub(crate) fn directory_alternatives(alternatives: &[ResourceExpr]) -> bool {
    alternatives.iter().any(contains_unresolved)
        || alternatives.iter().all(|alternative| {
            matches!(
                alternative,
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { .. }
                }
            )
        })
}

fn fs_glob_anchoring(pattern: &str, platform: PathPlatform) -> PathAnchoring {
    // The shared glob grammar treats an escaped slash as a filesystem separator.
    if pattern.starts_with(r"\/") {
        PathAnchoring::Anchored
    } else {
        path_anchoring(pattern, platform)
    }
}

// Skip whole classes when interpreting Windows path separators. A backslash
// member there is glob syntax, including in a nested POSIX class or symbol.
fn windows_glob_class_end(body: &str) -> Option<usize> {
    let mut characters = body.char_indices().peekable();
    if let Some((_, '!' | '^')) = characters.peek() {
        characters.next();
    }
    if let Some((_, ']')) = characters.peek() {
        characters.next();
    }
    while let Some((at, character)) = characters.next() {
        match character {
            '\\' => {
                characters.next();
            }
            '[' => {
                let Some(&(_, delimiter @ (':' | '.' | '='))) = characters.peek() else {
                    continue;
                };
                characters.next();
                loop {
                    let (_, member) = characters.next()?;
                    if member == delimiter && matches!(characters.peek(), Some((_, ']'))) {
                        characters.next();
                        break;
                    }
                }
            }
            ']' => return Some(at + 1),
            _ => {}
        }
    }
    None
}

fn windows_glob_separators(pattern: &str, platform: PathPlatform) -> std::borrow::Cow<'_, str> {
    // Glob assembly escapes literal backslashes. On Windows those bytes
    // name separators outside bracket classes. Other escapes quote syntax.
    if platform != PathPlatform::Windows || !pattern.contains(r"\\") {
        return pattern.into();
    }
    let mut normalized = String::with_capacity(pattern.len());
    let mut rest = pattern;
    while let Some(index) = rest.find(['[', '\\']) {
        normalized.push_str(&rest[..index]);
        rest = &rest[index..];
        if let Some(body) = rest.strip_prefix('[') {
            let Some(end) = windows_glob_class_end(body) else {
                break;
            };
            normalized.push_str(&rest[..end + 1]);
            rest = &rest[end + 1..];
        } else if let Some(tail) = rest.strip_prefix(r"\\") {
            normalized.push('/');
            rest = tail;
        } else {
            let mut chars = rest.chars();
            let token = chars.next().unwrap();
            normalized.push(token);
            if token == '\\' {
                normalized.extend(chars.next());
            }
            rest = chars.as_str();
        }
    }
    normalized.push_str(rest);
    normalized.into()
}

/// Spell a shell glob in the filesystem namespace, keeping its wildcard tokens.
pub(crate) fn shell_glob_path(pattern: &str, platform: PathPlatform) -> std::borrow::Cow<'_, str> {
    let pattern = windows_glob_separators(pattern, platform);
    let pattern = if platform == PathPlatform::Windows {
        windows_local_glob_path(pattern)
    } else {
        pattern
    };
    if let std::borrow::Cow::Owned(mounted) = drive_mount_path(&pattern, platform) {
        return mounted.into();
    }
    if platform == PathPlatform::Windows
        && let [drive, b':', b'/', ..] = pattern.as_bytes()
        && drive.is_ascii_lowercase()
    {
        let mut pattern = pattern.into_owned();
        pattern[..1].make_ascii_uppercase();
        return pattern.into();
    }
    pattern
}

/// Canonicalize the literal prefix of a Windows glob without interpreting or
/// rewriting the wildcard tail. Glob escapes in the prefix are decoded before
/// applying the same local-device and loopback-share rule as concrete paths.
fn windows_local_glob_path(pattern: std::borrow::Cow<'_, str>) -> std::borrow::Cow<'_, str> {
    let mut literal = String::new();
    let mut tail_at = pattern.len();
    let mut characters = pattern.char_indices();
    while let Some((at, character)) = characters.next() {
        match character {
            '\\' => match characters.next() {
                Some((_, escaped)) => literal.push(escaped),
                None => literal.push(character),
            },
            '*' | '?' | '[' => {
                tail_at = at;
                break;
            }
            _ => literal.push(character),
        }
    }
    let local = effinterp_proto::windows_local_path(&literal);
    if matches!(local, std::borrow::Cow::Borrowed(_)) {
        return pattern;
    }
    let mut canonical = escape_fs_glob_path(&local.replace('\\', "/"));
    canonical.push_str(&pattern[tail_at..]);
    canonical.into()
}

/// Anchor a filesystem glob in the invocation's path syntax.
pub(crate) fn filesystem_glob(
    pattern: &str,
    cwd: Option<ResourceExpr>,
    platform: PathPlatform,
) -> ResourceExpr {
    let pattern = shell_glob_path(pattern, platform);
    let leaf = ResourceExpr::Pattern {
        pattern: effinterp_proto::ResourcePattern::FsPath {
            glob: pattern.to_string(),
            narrowing: Default::default(),
        },
    };
    match fs_glob_anchoring(&pattern, platform) {
        PathAnchoring::Anchored => return leaf,
        PathAnchoring::DriveRelative => return unresolved_resource("filesystem"),
        PathAnchoring::Relative => {}
    }
    match cwd {
        Some(ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        }) if is_absolute(&path) => ResourceExpr::Pattern {
            pattern: effinterp_proto::ResourcePattern::FsPath {
                glob: format!(
                    "{}/{pattern}",
                    escape_fs_glob_path(path.trim_end_matches('/'))
                ),
                narrowing: Default::default(),
            },
        },
        cwd => ResourceExpr::Join {
            parts: vec![
                cwd.unwrap_or_else(|| ResourceExpr::Parameter {
                    name: "cwd".to_string(),
                }),
                leaf,
            ],
        },
    }
}

/// Lexically normalize a path keeping its anchoring: `/a/./b` -> `/a/b`,
/// `a/../b` -> `b`. Relative paths stay relative (a repo-rooted namespace
/// uses them alongside `/`-anchored ones).
pub(crate) fn normalize_path(path: &str) -> String {
    effinterp_proto::normalize_path(path, PathPlatform::Posix)
}

/// Join a file spec onto a base directory: an anchored spec stands alone; a
/// relative spec needs a known base (which may itself be relative). None when
/// a relative spec has no base to resolve against.
pub(crate) fn join_file(base: Option<&str>, spec: &str) -> Option<String> {
    let platform = path_platform(base);
    join_file_on_platform(base, spec, platform)
}

/// Join a file operand in the known path syntax, independently of the host running analysis.
pub(crate) fn join_file_on_platform(
    base: Option<&str>,
    spec: &str,
    platform: PathPlatform,
) -> Option<String> {
    let joined = match path_anchoring(spec, platform) {
        PathAnchoring::Anchored => spec.to_string(),
        PathAnchoring::DriveRelative => return None,
        PathAnchoring::Relative => match base? {
            "" => spec.to_string(),
            base => format!("{base}/{spec}"),
        },
    };
    if keeps_process_link_spelling(&joined, platform) {
        return Some(joined);
    }
    Some(effinterp_proto::normalize_path(&joined, platform))
}

/// Resolve a launched source operand only when the command names it relative
/// to a known repository directory. An absolute runtime path does not
/// identify a repository file without mount evidence. The empty base is the
/// repository root; no base means the cwd is unknown.
pub(crate) fn join_relative_file(base: Option<&str>, spec: &str) -> Option<String> {
    let platform = path_platform(base);
    if base.is_some_and(|base| effinterp_proto::is_absolute_path(base, platform))
        || path_anchoring(spec, platform) != PathAnchoring::Relative
    {
        None
    } else {
        join_file(base, spec)
    }
}

/// Resolve a source path while retaining whether it names the host or the
/// repository namespace.
pub(crate) fn join_source_path(
    base: Option<&str>,
    spec: &str,
) -> Option<(crate::SourceNamespace, String)> {
    // An absolute source names its namespace even after the cwd was lost.
    let base = base.or_else(|| spec.starts_with('/').then_some("/"))?;
    let platform = path_platform(Some(base));
    if path_anchoring(spec, platform) == PathAnchoring::DriveRelative {
        return None;
    }
    let namespace = if effinterp_proto::is_absolute_path(base, platform)
        || path_anchoring(spec, platform) == PathAnchoring::Anchored
    {
        crate::SourceNamespace::Host
    } else {
        crate::SourceNamespace::Repository
    };
    join_file(Some(base), spec).map(|path| (namespace, path))
}

/// The directory of a path within its namespace: `/a/b` -> `/a`, `a/b` -> `a`,
/// a bare name -> "" (the namespace root). A canonical Windows path retains
/// its anchor and any separator needed to preserve the parent's name.
pub(crate) fn parent_dir(path: &str) -> String {
    if path_platform(Some(path)) == PathPlatform::Windows || path.starts_with("//") {
        // The Windows normalizer consumes the directory component even if it
        // has a retained separator, and stops at a drive or UNC share root.
        return effinterp_proto::normalize_path(&format!("{path}/.."), PathPlatform::Windows);
    }
    let trimmed = path.trim_end_matches('/');
    match trimmed.rsplit_once('/') {
        Some(("", _)) => "/".to_string(),
        Some((dir, _)) => dir.to_string(),
        None if trimmed.is_empty() && path.starts_with('/') => "/".to_string(),
        None => String::new(),
    }
}

/// Join a relative directory change onto a known cwd.
pub(crate) fn join_cwd(cwd: &str, dir: &str) -> String {
    let platform = path_platform(Some(cwd));
    match path_anchoring(dir, platform) {
        PathAnchoring::Anchored | PathAnchoring::DriveRelative => {
            effinterp_proto::normalize_path(dir, platform)
        }
        PathAnchoring::Relative if cwd.is_empty() => effinterp_proto::normalize_path(dir, platform),
        PathAnchoring::Relative => {
            effinterp_proto::normalize_path(&format!("{cwd}/{dir}"), platform)
        }
    }
}

/// The executable identity for argv[0]: a bare name resolves via PATH (a
/// host fact we do not have), so only operands containing `/` get a path.
pub(crate) fn executable_identity(argv0: &str, cwd: Option<&str>) -> ResourceIdentity {
    process_identity(&[crate::word::Word::literal(argv0)], cwd)
}

/// The canonical process identity for one recovered command vector.
pub(crate) fn process_identity(argv: &[crate::word::Word], cwd: Option<&str>) -> ResourceIdentity {
    let cwd = cwd.map(|cwd| ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath {
            path: effinterp_proto::normalize_path(cwd, PathPlatform::Posix),
        },
    });
    process_identity_with_cwd(argv, cwd)
}

pub(crate) fn process_identity_with_cwd(
    argv: &[crate::word::Word],
    cwd: Option<ResourceExpr>,
) -> ResourceIdentity {
    let argv0 = argv
        .first()
        .and_then(crate::word::Word::as_literal)
        .unwrap_or("");
    let executable = argv0.rsplit('/').next().unwrap_or(argv0).to_string();
    let path = if argv0.contains('/') {
        match effinterp_proto::filesystem_path(argv0, cwd.clone(), PathPlatform::Posix) {
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } => Some(path),
            _ => None,
        }
    } else {
        None
    };
    ResourceIdentity::Process {
        executable,
        path,
        argv: argv
            .iter()
            .skip(1)
            .map(|word| command_word(word, cwd.as_ref()))
            .collect(),
        cwd: cwd.map(Box::new),
    }
}

fn command_word(word: &crate::word::Word, cwd: Option<&ResourceExpr>) -> ResourceExpr {
    if word
        .parts
        .iter()
        .any(|part| matches!(part, crate::word::WordPart::Glob(_)))
    {
        return resolve_fs_word_with_cwd(word, cwd.cloned());
    }
    use crate::word::WordPart;
    if let Some(value) = word.as_literal() {
        return ResourceExpr::Literal {
            value: value.to_string(),
        };
    }
    ResourceExpr::Join {
        parts: word
            .parts
            .iter()
            .map(|part| match part {
                WordPart::Literal(value) => ResourceExpr::Literal {
                    value: value.clone(),
                },
                WordPart::Env(name) => ResourceExpr::Environment { name: name.clone() },
                WordPart::Value(value) => value.clone(),
                WordPart::Glob(pattern) => ResourceExpr::Pattern {
                    pattern: effinterp_proto::ResourcePattern::FsPath {
                        glob: pattern.clone(),
                        narrowing: Default::default(),
                    },
                },
                WordPart::Union(alternatives) => ResourceExpr::Union {
                    alternatives: alternatives
                        .iter()
                        .map(|word| command_word(word, cwd))
                        .collect(),
                },
                WordPart::Unknown => unresolved_resource("process"),
            })
            .collect(),
    }
}

/// Escape a literal filesystem path before embedding it in the shared glob grammar.
pub(crate) fn escape_fs_glob_path(path: &str) -> String {
    let mut escaped = String::new();
    for c in path.chars() {
        if matches!(c, '*' | '?' | '[' | ']' | '\\') {
            escaped.push('\\');
        }
        escaped.push(c);
    }
    escaped
}

/// Bounded source operand alternatives. A leading wildcard spans directories;
/// subsequent wildcards cannot cross a path separator.
#[derive(Debug, Clone)]
pub struct SourcePattern {
    patterns: Vec<String>,
}

impl SourcePattern {
    pub(crate) fn from_word(word: &crate::word::Word, base: Option<&str>) -> Option<Self> {
        let mut pattern = Self::derive(word, true)?;
        // Captured path values already carry the cwd used by their producer.
        let base = if matches!(word.parts.first(), Some(crate::word::WordPart::Value(_))) {
            Some("")
        } else {
            base
        };
        for path in &mut pattern.patterns {
            if !path.starts_with('\0') {
                *path = join_file(base, path)?;
            }
        }
        Some(pattern)
    }

    pub(crate) fn from_command_word(word: &crate::word::Word) -> Option<Self> {
        if !word
            .parts
            .iter()
            .any(|part| matches!(part, crate::word::WordPart::Literal(text) if !text.is_empty()))
        {
            return None;
        }
        Self::derive(word, false)
    }

    fn derive(word: &crate::word::Word, fixed_basename: bool) -> Option<Self> {
        use crate::word::WordPart;
        fn expand(word: &crate::word::Word) -> Option<Vec<String>> {
            let mut out = vec![String::new()];
            for part in &word.parts {
                let pieces = match part {
                    WordPart::Literal(text) if !text.contains('\0') => vec![text.clone()],
                    WordPart::Value(value) => {
                        fn resource_word(value: &ResourceExpr) -> crate::word::Word {
                            use crate::word::Word;
                            match value {
                                ResourceExpr::Literal { value } => Word::literal(value),
                                ResourceExpr::Concrete {
                                    identity: ResourceIdentity::FsPath { path },
                                } => Word::literal(path),
                                ResourceExpr::Join { parts } => Word::new(
                                    parts
                                        .iter()
                                        .flat_map(|part| resource_word(part).parts)
                                        .collect(),
                                ),
                                ResourceExpr::Union { alternatives } => {
                                    Word::new(vec![WordPart::Union(
                                        alternatives.iter().map(resource_word).collect(),
                                    )])
                                }
                                _ => Word::new(vec![WordPart::Unknown]),
                            }
                        }
                        expand(&resource_word(value))?
                    }
                    WordPart::Union(words) => {
                        let mut pieces = Vec::new();
                        for word in words {
                            pieces.extend(expand(word)?);
                            if pieces.len() > 256 {
                                return None;
                            }
                        }
                        pieces
                    }
                    _ => vec!["\0".to_string()],
                };
                if out.len().saturating_mul(pieces.len()) > 256 {
                    return None;
                }
                out = out
                    .iter()
                    .flat_map(|prefix| pieces.iter().map(move |piece| format!("{prefix}{piece}")))
                    .collect();
            }
            Some(out)
        }
        let mut patterns = Vec::new();
        for pattern in expand(word)? {
            let basename = pattern.rsplit('/').next()?;
            if fixed_basename && (basename.is_empty() || basename.ends_with('\0')) {
                continue;
            }
            let mut components = Vec::new();
            let mut after_free_prefix = false;
            for (index, component) in pattern.split('/').enumerate() {
                if after_free_prefix && matches!(component, "." | "..") {
                    // The parent of an arbitrary-depth prefix ending in literal text
                    // (`${A}x/..`) is itself an arbitrary prefix, so the literal
                    // suffix is gone; a bare leading wildcard absorbs '..' unchanged.
                    if component == ".." {
                        components[0] = "\0";
                    }
                    continue;
                }
                // Only the leading wildcard spans directories; other wildcards
                // are single components that normalize_path can cancel with '..'.
                after_free_prefix = index == 0 && component.starts_with('\0');
                components.push(component);
            }
            patterns.push(normalize_path(&components.join("/")));
        }
        (!patterns.is_empty()).then_some(Self { patterns })
    }

    /// Match a normalized path in the resolver's namespace, without filesystem I/O.
    pub fn matches(&self, path: &str) -> bool {
        self.patterns
            .iter()
            .flat_map(|pattern| {
                std::iter::once(pattern.as_str()).chain(pattern.strip_prefix("\0/"))
            })
            .any(|pattern| {
                let mut previous = vec![false; path.len() + 1];
                previous[0] = true;
                for (index, byte) in pattern.bytes().enumerate() {
                    let mut next = vec![false; path.len() + 1];
                    if byte == 0 {
                        next[0] = previous[0];
                        for (offset, candidate) in path.bytes().enumerate() {
                            next[offset + 1] = previous[offset + 1]
                                || (next[offset] && (index == 0 || candidate != b'/'));
                        }
                    } else {
                        for (offset, candidate) in path.bytes().enumerate() {
                            next[offset + 1] = previous[offset] && byte == candidate;
                        }
                    }
                    previous = next;
                }
                previous[path.len()]
            })
    }
}

/// Split a selected-path union when an unresolved spelling would hide a
/// labelable path. Labelable effects come last for callers that keep one slot.
pub(crate) fn separate_unresolved_path_union(resource: ResourceExpr) -> Vec<ResourceExpr> {
    separate_path_union(resource, false)
}

fn separate_path_union(resource: ResourceExpr, captured_delete: bool) -> Vec<ResourceExpr> {
    let ResourceExpr::Union { alternatives } = &resource else {
        return vec![resource];
    };
    let needs_individual_labels = alternatives.iter().any(|alternative| {
        contains_unresolved(alternative)
            || captured_delete
                && !matches!(
                    alternative,
                    ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { .. }
                    }
                )
    });
    let labelable = alternatives.iter().any(labelable_fs_alternative);
    if !needs_individual_labels || !labelable || directory_and_descendants(alternatives) {
        return vec![resource];
    }
    let mut alternatives = alternatives.clone();
    // Non-labelable spellings first, so the last effect is one a guard can see.
    alternatives.sort_by_key(labelable_fs_alternative);
    alternatives
}

fn contains_unresolved(resource: &ResourceExpr) -> bool {
    match resource {
        ResourceExpr::Unresolved { .. } => true,
        ResourceExpr::Join { parts } => parts.iter().any(contains_unresolved),
        ResourceExpr::Union { alternatives } => alternatives.iter().any(contains_unresolved),
        ResourceExpr::Property { base, .. } => contains_unresolved(base),
        _ => false,
    }
}

fn labelable_fs_alternative(resource: &ResourceExpr) -> bool {
    match resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { .. },
        } => true,
        ResourceExpr::Pattern { pattern } => {
            matches!(pattern, effinterp_proto::ResourcePattern::FsPath { .. })
        }
        _ => false,
    }
}

/// A union of resolved operand spellings can name distinct paths, each of
/// which needs its own label. A subtree is still one selection.
pub(crate) fn separate_word_path_union(
    resource: ResourceExpr,
    word: &Word,
    is_delete: bool,
) -> Vec<ResourceExpr> {
    match resource {
        ResourceExpr::Union { alternatives }
            if matches!(word.parts.as_slice(), [WordPart::Union(words)]
                if words.iter().all(|word| word.parts.iter().all(|part|
                    !matches!(part, WordPart::Unknown | WordPart::Env(_)))))
                && !directory_and_descendants(&alternatives) =>
        {
            alternatives
        }
        resource => {
            // The bridge can observe a union of concrete paths together.
            // Keep a concrete fallback visible beside a symbolic stdout
            // alternative, such as the directory a mktemp call creates.
            let captured_delete = is_delete
                && matches!(
                    word.parts.as_slice(),
                    [WordPart::Value(ResourceExpr::Union { .. })]
                );
            separate_path_union(resource, captured_delete)
        }
    }
}

fn directory_and_descendants(alternatives: &[ResourceExpr]) -> bool {
    let [first, second] = alternatives else {
        return false;
    };
    let (path, glob) = match (first, second) {
        (
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            },
            ResourceExpr::Pattern { pattern },
        )
        | (
            ResourceExpr::Pattern { pattern },
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            },
        ) => {
            let effinterp_proto::ResourcePattern::FsPath { glob, .. } = pattern else {
                return false;
            };
            (path.as_str(), glob.as_str())
        }
        _ => return false,
    };
    if !path.starts_with('/') {
        return false;
    }
    let mut expected = String::new();
    for character in path.trim_end_matches('/').chars() {
        if matches!(character, '*' | '?' | '[' | ']' | '\\') {
            expected.push('\\');
        }
        expected.push(character);
    }
    expected.push_str("/**");
    glob == expected
}

/// Resolve a container path through its most specific mount.
pub(crate) fn mounted_path<'a>(
    path: &'a str,
    storage: &'a [ContainerStorage],
    write: bool,
) -> Option<(&'a ResourceExpr, &'a str)> {
    // A nested mount hides its parent's backing path, including when the
    // nested mount is a named volume or read-only.
    let (mount, suffix, _) = storage
        .iter()
        .filter_map(|mount| {
            let target = match mount {
                ContainerStorage::BindMount { container_path, .. }
                | ContainerStorage::Volume { container_path, .. } => container_path,
            };
            let ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path: target },
            } = target
            else {
                return None;
            };
            let suffix = if path == target {
                ""
            } else {
                path.strip_prefix(target.trim_end_matches('/'))?
                    .strip_prefix('/')?
            };
            Some((mount, suffix, target.len()))
        })
        .max_by_key(|(_, _, length)| *length)?;
    match mount {
        ContainerStorage::BindMount {
            host_path,
            read_only,
            ..
        } if !write || !read_only => Some((host_path, suffix)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_patterns_bound_components_and_reanchor_unknown_prefixes() {
        use crate::word::{Word, WordPart};
        let word = |tail: &str| {
            Word::new(vec![
                WordPart::Env("ROOT".into()),
                WordPart::Literal(tail.into()),
            ])
        };
        let pattern = SourcePattern::from_word(&word("/../lib/util.sh"), Some("")).unwrap();
        assert!(pattern.matches("lib/util.sh"));
        assert!(pattern.matches("a/b/lib/util.sh"));
        assert!(!pattern.matches("lib/util.sh.old"));
        let command = Word::new(vec![
            WordPart::Literal("lib/".into()),
            WordPart::Unknown,
            WordPart::Literal(".sh".into()),
        ]);
        let pattern = SourcePattern::from_word(&command, Some("/work")).unwrap();
        assert!(pattern.matches("/work/lib/a.sh"));
        assert!(!pattern.matches("/work/lib/sub/a.sh"));
        for (tail, expected) in [
            ("/../x.sh", "lib/x.sh"),
            ("/./../x.sh", "lib/x.sh"),
            ("/../../x.sh", "x.sh"),
            ("/./x.sh", "lib/sub/x.sh"),
        ] {
            let operand = Word::new(vec![
                WordPart::Literal("lib/".into()),
                WordPart::Unknown,
                WordPart::Literal(tail.into()),
            ]);
            let pattern = SourcePattern::from_word(&operand, Some("")).unwrap();
            assert!(pattern.matches(expected), "{tail}: {pattern:?}");
            assert!(!pattern.matches("lib/sub/deep/x.sh"));
            if tail.contains("..") {
                assert!(!pattern.matches("lib/sub/x.sh"));
                assert!(!pattern.matches("lib/other/x.sh"));
            }
        }
        let pattern = SourcePattern::from_word(&word("/./../../include.sh"), Some("")).unwrap();
        assert!(pattern.matches("test/e2e/include.sh"));
        for tail in ["x/../y.sh", "x/./../y.sh", "x/../../y.sh"] {
            let pattern = SourcePattern::from_word(&word(tail), Some("")).unwrap();
            assert!(pattern.matches("y.sh"), "{tail}: {pattern:?}");
            assert!(pattern.matches("lib/y.sh"), "{tail}: {pattern:?}");
        }
        let pattern = SourcePattern::from_word(&word("x/./y.sh"), Some("")).unwrap();
        assert!(pattern.matches("barx/y.sh"));
        assert!(!pattern.matches("y.sh"));
        let captured = Word::new(vec![
            WordPart::Value(ResourceExpr::Literal {
                value: "test/e2e/sub".into(),
            }),
            WordPart::Literal("/../include.sh".into()),
        ]);
        let pattern = SourcePattern::from_word(&captured, Some("test/e2e")).unwrap();
        assert!(pattern.matches("test/e2e/include.sh"));
        assert!(SourcePattern::from_word(&word(""), Some("")).is_none());
    }

    #[test]
    fn normalizes_dots_and_parents() {
        assert_eq!(normalize_path("/a/./b//c/../d"), "/a/b/d");
        assert_eq!(normalize_path("/../x"), "/x");
        assert_eq!(normalize_path("/"), "/");
    }

    #[test]
    fn windows_parent_preserves_directory_identity_and_root() {
        for (path, expected) in [
            ("C:/docs../meeting /", "C:/docs../"),
            ("C:/docs../", "C:/"),
            ("C:/", "C:/"),
            ("//srv/share/docs../meeting /", "//srv/share/docs../"),
            ("//srv/share/docs../", "//srv/share"),
            ("//srv/share", "//srv/share"),
        ] {
            assert_eq!(parent_dir(path), expected, "{path:?}");
        }
    }

    #[test]
    fn relative_without_cwd_stays_symbolic() {
        assert!(matches!(
            resolve_fs_path("cache", None),
            ResourceExpr::Join { .. }
        ));
    }

    #[test]
    fn repo_namespace_joins_preserve_leading_parent_components() {
        assert_eq!(join_file(Some("dir"), ".."), Some(".".to_string()));
        assert_eq!(
            join_file(Some("dir"), "../../outside"),
            Some("../outside".to_string())
        );
    }

    #[test]
    fn launched_source_paths_must_be_relative() {
        assert_eq!(
            join_relative_file(Some("app"), "job.py"),
            Some("app/job.py".to_string())
        );
        assert_eq!(
            join_relative_file(Some(""), "job.py"),
            Some("job.py".to_string())
        );
        assert_eq!(join_relative_file(None, "job.py"), None);
        assert_eq!(join_relative_file(Some("app"), "/app/job.py"), None);
        assert_eq!(join_relative_file(Some("/app"), "job.py"), None);
    }

    #[test]
    fn source_paths_retain_their_namespace() {
        assert_eq!(
            join_source_path(Some("app"), "job.py"),
            Some((crate::SourceNamespace::Repository, "app/job.py".to_string()))
        );
        assert_eq!(
            join_source_path(Some("/work"), "job.py"),
            Some((crate::SourceNamespace::Host, "/work/job.py".to_string()))
        );
        assert_eq!(
            join_source_path(Some("app"), "/work/job.py"),
            Some((crate::SourceNamespace::Host, "/work/job.py".to_string()))
        );
        assert_eq!(join_source_path(None, "job.py"), None);
    }
}
