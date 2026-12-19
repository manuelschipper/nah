//! Resolves the Windows shell process launches Codex can make for a `Bash`
//! (`exec_command`) hook call, narrowed by observed host executable availability.
//!
//! Codex's `PreToolUse` hook (`codex-rs/core/src/tools/handlers/unified_exec/exec_command.rs`,
//! checked at `0.177.3` / `rust-v0.177.3`) emits `tool_name: "Bash"` and
//! `tool_input: {"command": cmd}` while omitting the per-call `shell` override
//! and `login` flag (`allow_login_shell` defaults to `true`). On Windows
//! (`codex-rs/shell-command/src/shell_detect.rs`, `codex-rs/core/src/shell.rs`):
//! - Default session shell: `CODEX_POWERSHELL_PATH` (drive-rooted `pwsh.exe` or
//!   `powershell.exe` outside `WindowsApps`) -> `pwsh` on `PATH` or
//!   `C:\Program Files\PowerShell\7\pwsh.exe` -> `powershell` on `PATH` or
//!   `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` -> `cmd.exe`.
//!   Elevated/Mxc sandboxes replace a Store `WindowsApps` PowerShell with an
//!   unpackaged `pwsh` or `powershell`.
//! - Per-call `shell` override: selects `PowerShell`, `Cmd`, `Bash`, `Sh`, or
//!   `Zsh` via `PATH` (+ fallback paths), falling back to `cmd.exe` when absent.
//! - Arguments: PowerShell uses `[-NoProfile] -Command <cmd>`; `cmd.exe` uses
//!   `/c <cmd>`; `bash`/`sh`/`zsh` use `-lc <cmd>` (login) or `-c <cmd>`.

use std::collections::BTreeMap;
use std::sync::Arc;

use effinterp_engine::{ObservationBudget, ObservationResolver};
use effinterp_proto::{Fact, ObservationOutcome, ObservationQuery, PathKind};
use nah_proto::ctx::{AbsolutePath, Platform};

use super::EvidenceBudget;

/// Maximum `PATH` entries probed before treating remaining entries as unknown.
const MAX_PATH_DIRECTORIES: usize = 64;
/// Maximum observation requests spent resolving Codex Windows shell candidates.
const MAX_SHELL_PROBE_REQUESTS: u64 = 128;

const DEFAULT_WINDOWS_PATHEXT: &[&str] = &[".COM", ".EXE", ".BAT", ".CMD"];
const PWSH_FALLBACK_PATHS: &[&str] = &[r"C:\Program Files\PowerShell\7\pwsh.exe"];
const POWERSHELL_FALLBACK_PATHS: &[&str] =
    &[r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"];
const BASH_FALLBACK_PATHS: &[&str] = &["/bin/bash", "/usr/bin/bash"];
const SH_FALLBACK_PATHS: &[&str] = &["/bin/sh"];
const ZSH_FALLBACK_PATHS: &[&str] = &["/bin/zsh"];

/// One environment variable reading supplied to Codex Windows shell discovery.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum ObservedEnvValue {
    Value(String),
    Unset,
    #[default]
    Unknown,
}

/// Host environment variables that govern Codex's Windows shell discovery.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CodexWindowsShellHost {
    pub codex_powershell_path: ObservedEnvValue,
    pub path: ObservedEnvValue,
    pub pathext: ObservedEnvValue,
}

/// One concrete shell launch (`argv`) Codex may execute on Windows for a `Bash` call.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CodexWindowsShellLaunch {
    pub label: String,
    pub argv: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FilePresence {
    File,
    Absent,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum WhichResult {
    Found(String),
    Absent,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PowerShellProgram {
    Pwsh,
    WindowsPowerShell,
}

impl PowerShellProgram {
    fn exe_name(self) -> &'static str {
        match self {
            Self::Pwsh => "pwsh.exe",
            Self::WindowsPowerShell => "powershell.exe",
        }
    }
}

/// Resolves every Windows shell launch (`argv`) Codex can make for `command`
/// given observed host environment values and executable availability under `budget`.
///
/// Unobserved environment or path facts stay conservative so no reachable shell
/// launch is dropped when host availability cannot be proven.
pub fn resolve_codex_windows_shell_launches(
    command: &str,
    cwd: &str,
    host: &CodexWindowsShellHost,
    budget: &EvidenceBudget,
) -> Vec<CodexWindowsShellLaunch> {
    let resolver: Option<Arc<dyn ObservationResolver>> =
        budget.observations.clone().or_else(|| {
            AbsolutePath::new(Platform::Windows, cwd).ok().map(|cwd| {
                Arc::new(crate::path_observation::HostPathObservations::new(
                    cwd,
                    budget.deadline.clone(),
                    MAX_SHELL_PROBE_REQUESTS,
                    budget.listings.clone(),
                )) as Arc<dyn ObservationResolver>
            })
        });
    let mut probe = ShellProbe::new(resolver.as_deref(), budget, cwd);
    let pathext = parse_pathext(&host.pathext);

    let mut launches = Vec::new();
    let powershells = resolve_powershell_programs(host, &pathext, &mut probe);
    for ps in powershells {
        let exe = ps.exe_name();
        launches.push(CodexWindowsShellLaunch {
            label: format!("{exe} -Command"),
            argv: vec![exe.to_owned(), "-Command".to_owned(), command.to_owned()],
        });
        launches.push(CodexWindowsShellLaunch {
            label: format!("{exe} -NoProfile -Command"),
            argv: vec![
                exe.to_owned(),
                "-NoProfile".to_owned(),
                "-Command".to_owned(),
                command.to_owned(),
            ],
        });
    }

    // `cmd.exe` is always reachable on Windows via per-call `shell: "cmd"` or
    // Codex's `ultimate_fallback_shell()`.
    launches.push(CodexWindowsShellLaunch {
        label: "cmd.exe /c".to_owned(),
        argv: vec!["cmd.exe".to_owned(), "/c".to_owned(), command.to_owned()],
    });

    for (shell, fallbacks) in [
        ("bash", BASH_FALLBACK_PATHS),
        ("sh", SH_FALLBACK_PATHS),
        ("zsh", ZSH_FALLBACK_PATHS),
    ] {
        if probe.which_windows(shell, fallbacks, &host.path, &pathext) != WhichResult::Absent {
            launches.push(CodexWindowsShellLaunch {
                label: format!("{shell} -lc"),
                argv: vec![shell.to_owned(), "-lc".to_owned(), command.to_owned()],
            });
            launches.push(CodexWindowsShellLaunch {
                label: format!("{shell} -c"),
                argv: vec![shell.to_owned(), "-c".to_owned(), command.to_owned()],
            });
        }
    }

    launches
}

/// Which PowerShell executable(s) Codex can select on this host.
fn resolve_powershell_programs(
    host: &CodexWindowsShellHost,
    pathext: &[String],
    probe: &mut ShellProbe<'_>,
) -> Vec<PowerShellProgram> {
    let mut selected = Vec::new();
    let mut push_unique = |program: PowerShellProgram| {
        if !selected.contains(&program) {
            selected.push(program);
        }
    };

    if let ObservedEnvValue::Value(override_path) = &host.codex_powershell_path
        && let Some(program) = desktop_powershell_program(override_path)
    {
        match probe.file_presence(override_path) {
            FilePresence::File => {
                // Valid `CODEX_POWERSHELL_PATH` is outside WindowsApps and
                // pins Codex's session PowerShell; per-call `shell: "pwsh"` /
                // `"powershell"` resolves to the same `PowerShell` session shell.
                push_unique(program);
                return selected;
            }
            FilePresence::Unknown => push_unique(program),
            FilePresence::Absent => {}
        }
    }

    match probe.which_windows("pwsh", PWSH_FALLBACK_PATHS, &host.path, pathext) {
        WhichResult::Found(found) => {
            push_unique(PowerShellProgram::Pwsh);
            // Store PowerShell under `WindowsApps` is replaced in elevated/Mxc
            // sandboxes by an unpackaged `pwsh` or `powershell`.
            if is_windows_apps_path(&found)
                && probe.which_windows("powershell", POWERSHELL_FALLBACK_PATHS, &host.path, pathext)
                    != WhichResult::Absent
            {
                push_unique(PowerShellProgram::WindowsPowerShell);
            }
        }
        WhichResult::Absent => {
            if probe.which_windows("powershell", POWERSHELL_FALLBACK_PATHS, &host.path, pathext)
                != WhichResult::Absent
            {
                push_unique(PowerShellProgram::WindowsPowerShell);
            }
        }
        WhichResult::Unknown => {
            push_unique(PowerShellProgram::Pwsh);
            if probe.which_windows("powershell", POWERSHELL_FALLBACK_PATHS, &host.path, pathext)
                != WhichResult::Absent
            {
                push_unique(PowerShellProgram::WindowsPowerShell);
            }
        }
    }

    selected
}

/// Matches Codex's `is_desktop_powershell_path` + non-`WindowsApps` check
/// (`shell_detect.rs:155-192,380-390`).
fn desktop_powershell_program(path: &str) -> Option<PowerShellProgram> {
    let trimmed = path.trim();
    let stripped = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    let bytes = stripped.as_bytes();
    let drive_rooted = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/');
    if !drive_rooted || is_windows_apps_path(stripped) {
        return None;
    }
    let basename = stripped.rsplit(['\\', '/']).next()?;
    if basename.eq_ignore_ascii_case("pwsh.exe") {
        Some(PowerShellProgram::Pwsh)
    } else if basename.eq_ignore_ascii_case("powershell.exe") {
        Some(PowerShellProgram::WindowsPowerShell)
    } else {
        None
    }
}

fn is_windows_apps_path(path: &str) -> bool {
    path.split(['\\', '/'])
        .any(|component| component.eq_ignore_ascii_case("WindowsApps"))
}

fn parse_pathext(env: &ObservedEnvValue) -> Vec<String> {
    match env {
        ObservedEnvValue::Value(value) => {
            let exts: Vec<String> = value
                .split(';')
                .map(str::trim)
                .filter(|ext| ext.starts_with('.') && ext.len() > 1 && !ext.contains(['/', '\\']))
                .map(str::to_owned)
                .collect();
            if exts.is_empty() {
                DEFAULT_WINDOWS_PATHEXT
                    .iter()
                    .map(|ext| (*ext).to_owned())
                    .collect()
            } else {
                exts
            }
        }
        ObservedEnvValue::Unset | ObservedEnvValue::Unknown => DEFAULT_WINDOWS_PATHEXT
            .iter()
            .map(|ext| (*ext).to_owned())
            .collect(),
    }
}

struct ShellProbe<'a> {
    resolver: Option<&'a dyn ObservationResolver>,
    budget: &'a EvidenceBudget,
    drive_prefix: String,
    remaining_requests: u64,
    path_cache: BTreeMap<String, FilePresence>,
    dir_listing_cache: BTreeMap<String, Option<Vec<(String, PathKind)>>>,
}

impl<'a> ShellProbe<'a> {
    fn new(
        resolver: Option<&'a dyn ObservationResolver>,
        budget: &'a EvidenceBudget,
        cwd: &str,
    ) -> Self {
        let bytes = cwd.as_bytes();
        let drive_prefix = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
        {
            format!("{}:", (bytes[0] as char).to_ascii_uppercase())
        } else {
            "C:".to_owned()
        };
        Self {
            resolver,
            budget,
            drive_prefix,
            remaining_requests: MAX_SHELL_PROBE_REQUESTS,
            path_cache: BTreeMap::new(),
            dir_listing_cache: BTreeMap::new(),
        }
    }

    fn observation_budget(&self) -> ObservationBudget {
        ObservationBudget {
            remaining_requests: self.remaining_requests,
            remaining_bytes: 128 * 1024,
            expired: self.budget.deadline_exceeded(),
        }
    }

    fn which_windows(
        &mut self,
        binary: &str,
        fallbacks: &[&str],
        path_env: &ObservedEnvValue,
        pathext: &[String],
    ) -> WhichResult {
        let mut saw_unknown = false;
        match path_env {
            ObservedEnvValue::Unknown => return WhichResult::Unknown,
            ObservedEnvValue::Unset => {}
            ObservedEnvValue::Value(path_str) => {
                let mut directories = path_str
                    .split(';')
                    .map(|entry| entry.trim().trim_matches('"'))
                    .filter(|entry| !entry.is_empty());
                for (index, dir) in directories.by_ref().enumerate() {
                    if index >= MAX_PATH_DIRECTORIES {
                        saw_unknown = true;
                        break;
                    }
                    // Skip non-drive-rooted PATH entries conservatively.
                    if !is_drive_rooted(dir) {
                        saw_unknown = true;
                        continue;
                    }
                    let candidates = windows_dir_candidates(dir, binary, pathext);
                    for candidate in candidates {
                        match self.file_presence(&candidate) {
                            FilePresence::File => return WhichResult::Found(candidate),
                            FilePresence::Absent => {}
                            FilePresence::Unknown => saw_unknown = true,
                        }
                    }
                }
            }
        }

        for fallback in fallbacks {
            let resolved = self.resolve_fallback(fallback);
            match self.file_presence(&resolved) {
                FilePresence::File => return WhichResult::Found(resolved),
                FilePresence::Absent => {}
                FilePresence::Unknown => saw_unknown = true,
            }
        }

        if saw_unknown {
            WhichResult::Unknown
        } else {
            WhichResult::Absent
        }
    }

    fn resolve_fallback(&self, fallback: &str) -> String {
        if let Some(rest) = fallback.strip_prefix('/') {
            format!("{}\\{}", self.drive_prefix, rest.replace('/', "\\"))
        } else {
            fallback.to_owned()
        }
    }

    fn file_presence(&mut self, path: &str) -> FilePresence {
        let key = path.to_ascii_lowercase();
        if let Some(&cached) = self.path_cache.get(&key) {
            return cached;
        }
        let Some(resolver) = self.resolver else {
            return FilePresence::Unknown;
        };
        if self.remaining_requests == 0 || self.budget.deadline_exceeded() {
            return FilePresence::Unknown;
        }
        self.remaining_requests -= 1;
        let query = ObservationQuery::Path {
            path: path.to_owned(),
        };
        let mut presence = match resolver.observe(&query, self.observation_budget()) {
            ObservationOutcome::Path(fact) => match fact.kind {
                PathKind::File => FilePresence::File,
                PathKind::Symlink => match fact.followed {
                    Fact::Known(target) => match target.kind {
                        Fact::Known(PathKind::File) => FilePresence::File,
                        Fact::Known(_) => FilePresence::Absent,
                        Fact::Unavailable(_) => FilePresence::Unknown,
                    },
                    Fact::Unavailable(_) => FilePresence::Unknown,
                },
                PathKind::Missing | PathKind::Directory | PathKind::Fifo | PathKind::Other => {
                    FilePresence::Absent
                }
            },
            ObservationOutcome::Listing(_) | ObservationOutcome::Refused(_) => {
                FilePresence::Unknown
            }
        };

        // In supplied-state fixtures a directory may be declared via a complete
        // listing rather than one `Missing` entry per `PATHEXT` probe.
        if presence == FilePresence::Unknown
            && let Some((dir, name)) = split_windows_parent(path)
            && let Some(entries) = self.directory_listing(dir)
        {
            presence = entries
                .iter()
                .find(|(entry_name, _)| entry_name.eq_ignore_ascii_case(name))
                .map_or(FilePresence::Absent, |(_, kind)| match kind {
                    PathKind::File => FilePresence::File,
                    PathKind::Symlink => FilePresence::Unknown,
                    _ => FilePresence::Absent,
                });
        }

        self.path_cache.insert(key, presence);
        presence
    }

    fn directory_listing(&mut self, dir: &str) -> Option<Vec<(String, PathKind)>> {
        let key = dir.to_ascii_lowercase();
        if let Some(cached) = self.dir_listing_cache.get(&key) {
            return cached.clone();
        }
        let resolver = self.resolver?;
        if self.remaining_requests == 0 || self.budget.deadline_exceeded() {
            return None;
        }
        self.remaining_requests -= 1;
        let query = ObservationQuery::Listing {
            path: dir.to_owned(),
            depth: Some(1),
        };
        let listing = match resolver.observe(&query, self.observation_budget()) {
            ObservationOutcome::Listing(fact) => Some(
                fact.entries
                    .into_iter()
                    .map(|entry| (entry.path, entry.kind))
                    .collect(),
            ),
            _ => None,
        };
        self.dir_listing_cache.insert(key, listing.clone());
        listing
    }
}

fn is_drive_rooted(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
}

fn split_windows_parent(path: &str) -> Option<(&str, &str)> {
    let idx = path.rfind(['\\', '/'])?;
    let name = &path[idx + 1..];
    if name.is_empty() {
        return None;
    }
    let parent = &path[..idx];
    if parent.len() == 2 && parent.as_bytes()[1] == b':' {
        Some((&path[..=idx], name))
    } else if parent.is_empty() {
        None
    } else {
        Some((parent, name))
    }
}

fn windows_dir_candidates(dir: &str, binary: &str, pathext: &[String]) -> Vec<String> {
    let dir = dir.trim_end_matches(['\\', '/']);
    let mut candidates = Vec::new();
    let mut push = |name: String| {
        let full = format!("{dir}\\{name}");
        if !candidates
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(&full))
        {
            candidates.push(full);
        }
    };
    push(binary.to_owned());
    for ext in pathext {
        push(format!("{binary}{ext}"));
    }
    candidates
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use effinterp_engine::{ObservationBudget, ObservationResolver};
    use effinterp_proto::{
        Fact, ListingFact, ObservationOutcome, ObservationQuery, ObservationRefusal, PathFact,
        PathKind, PathTarget,
    };

    use super::*;

    struct FakeHost {
        paths: BTreeMap<String, PathKind>,
        listings: BTreeMap<String, Vec<String>>,
    }

    impl FakeHost {
        fn new() -> Self {
            Self {
                paths: BTreeMap::new(),
                listings: BTreeMap::new(),
            }
        }

        fn file(mut self, path: &str) -> Self {
            self.paths.insert(path.to_ascii_lowercase(), PathKind::File);
            self
        }

        fn missing(mut self, path: &str) -> Self {
            self.paths
                .insert(path.to_ascii_lowercase(), PathKind::Missing);
            self
        }

        fn listing(mut self, dir: &str, files: &[&str]) -> Self {
            self.listings.insert(
                dir.to_ascii_lowercase(),
                files.iter().map(|file| (*file).to_owned()).collect(),
            );
            self
        }
    }

    impl ObservationResolver for FakeHost {
        fn observe(
            &self,
            query: &ObservationQuery,
            _budget: ObservationBudget,
        ) -> ObservationOutcome {
            match query {
                ObservationQuery::Path { path } => {
                    let key = path.to_ascii_lowercase();
                    match self.paths.get(&key) {
                        Some(&kind) => ObservationOutcome::Path(PathFact {
                            entry: path.clone(),
                            kind,
                            followed: Fact::Known(PathTarget {
                                path: path.clone(),
                                kind: Fact::Known(kind),
                            }),
                            link_text: None,
                            executable: Some(kind == PathKind::File),
                            folds_case: Some(true),
                        }),
                        None => ObservationOutcome::Refused(ObservationRefusal::Unobserved),
                    }
                }
                ObservationQuery::Listing { path, depth } => {
                    let key = path.to_ascii_lowercase();
                    let Some(files) = self.listings.get(&key) else {
                        return ObservationOutcome::Refused(ObservationRefusal::Unobserved);
                    };
                    let dir = path.replace('\\', "/");
                    let full_files: Vec<String> = files
                        .iter()
                        .map(|file| format!("{}/{file}", dir.trim_end_matches('/')))
                        .collect();
                    let refs: Vec<&str> = full_files.iter().map(String::as_str).collect();
                    ListingFact::of_files(&dir, refs, *depth)
                        .map(ObservationOutcome::Listing)
                        .unwrap_or(ObservationOutcome::Refused(ObservationRefusal::Invalid))
                }
            }
        }
    }

    fn labels(launches: &[CodexWindowsShellLaunch]) -> Vec<&str> {
        launches
            .iter()
            .map(|launch| launch.label.as_str())
            .collect()
    }

    #[test]
    fn unobserved_host_keeps_every_codex_windows_shell_launch_mode() {
        let budget = EvidenceBudget::after(crate::REPLAY_EVIDENCE_BUDGET)
            .with_observations(Arc::new(FakeHost::new()));
        let launches = resolve_codex_windows_shell_launches(
            "git status",
            r"C:\workspace\project",
            &CodexWindowsShellHost::default(),
            &budget,
        );
        assert_eq!(
            labels(&launches),
            vec![
                "pwsh.exe -Command",
                "pwsh.exe -NoProfile -Command",
                "powershell.exe -Command",
                "powershell.exe -NoProfile -Command",
                "cmd.exe /c",
                "bash -lc",
                "bash -c",
                "sh -lc",
                "sh -c",
                "zsh -lc",
                "zsh -c",
            ]
        );
    }

    #[test]
    fn observed_pwsh_without_posix_shells_narrows_to_pwsh_and_cmd() {
        let host_fs = FakeHost::new()
            .file(r"C:\Program Files\PowerShell\7\pwsh.exe")
            .listing(r"C:\Program Files\PowerShell\7", &["pwsh.exe"])
            .listing(r"C:\Windows\System32", &["cmd.exe"])
            .missing(r"C:\bin\bash")
            .missing(r"C:\usr\bin\bash")
            .missing(r"C:\bin\sh")
            .missing(r"C:\bin\zsh");
        let budget = EvidenceBudget::after(crate::REPLAY_EVIDENCE_BUDGET)
            .with_observations(Arc::new(host_fs));
        let host = CodexWindowsShellHost {
            codex_powershell_path: ObservedEnvValue::Unset,
            path: ObservedEnvValue::Value(
                r"C:\Program Files\PowerShell\7;C:\Windows\System32".into(),
            ),
            pathext: ObservedEnvValue::Unset,
        };
        let launches = resolve_codex_windows_shell_launches(
            "git status",
            r"C:\workspace\project",
            &host,
            &budget,
        );
        assert_eq!(
            labels(&launches),
            vec![
                "pwsh.exe -Command",
                "pwsh.exe -NoProfile -Command",
                "cmd.exe /c"
            ]
        );
    }

    #[test]
    fn store_windowsapps_pwsh_retains_windows_powershell_sandbox_fallback() {
        let host_fs = FakeHost::new()
            .file(r"C:\Users\me\AppData\Local\Microsoft\WindowsApps\pwsh.exe")
            .file(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
            .listing(
                r"C:\Users\me\AppData\Local\Microsoft\WindowsApps",
                &["pwsh.exe"],
            )
            .missing(r"C:\bin\bash")
            .missing(r"C:\usr\bin\bash")
            .missing(r"C:\bin\sh")
            .missing(r"C:\bin\zsh");
        let budget = EvidenceBudget::after(crate::REPLAY_EVIDENCE_BUDGET)
            .with_observations(Arc::new(host_fs));
        let host = CodexWindowsShellHost {
            codex_powershell_path: ObservedEnvValue::Unset,
            path: ObservedEnvValue::Value(
                r"C:\Users\me\AppData\Local\Microsoft\WindowsApps".into(),
            ),
            pathext: ObservedEnvValue::Unset,
        };
        let launches = resolve_codex_windows_shell_launches(
            "git status",
            r"C:\workspace\project",
            &host,
            &budget,
        );
        assert_eq!(
            labels(&launches),
            vec![
                "pwsh.exe -Command",
                "pwsh.exe -NoProfile -Command",
                "powershell.exe -Command",
                "powershell.exe -NoProfile -Command",
                "cmd.exe /c",
            ]
        );
    }

    #[test]
    fn observed_git_bash_on_path_includes_bash_and_omits_absent_sh_zsh() {
        let host_fs = FakeHost::new()
            .file(r"C:\Program Files\Git\usr\bin\bash.exe")
            .listing(r"C:\Program Files\Git\usr\bin", &["bash.exe"])
            .missing(r"C:\Program Files\PowerShell\7\pwsh.exe")
            .file(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
            .missing(r"C:\bin\sh")
            .missing(r"C:\bin\zsh");
        let budget = EvidenceBudget::after(crate::REPLAY_EVIDENCE_BUDGET)
            .with_observations(Arc::new(host_fs));
        let host = CodexWindowsShellHost {
            codex_powershell_path: ObservedEnvValue::Unset,
            path: ObservedEnvValue::Value(r"C:\Program Files\Git\usr\bin".into()),
            pathext: ObservedEnvValue::Unset,
        };
        let launches = resolve_codex_windows_shell_launches(
            "git status",
            r"C:\workspace\project",
            &host,
            &budget,
        );
        assert_eq!(
            labels(&launches),
            vec![
                "powershell.exe -Command",
                "powershell.exe -NoProfile -Command",
                "cmd.exe /c",
                "bash -lc",
                "bash -c",
            ]
        );
    }

    #[test]
    fn codex_powershell_path_pins_desktop_powershell_program() {
        let host_fs = FakeHost::new()
            .file(r"C:\Program Files\Codex\resources\powershell.exe")
            .listing(r"C:\Windows\System32", &["cmd.exe"])
            .missing(r"C:\bin\bash")
            .missing(r"C:\usr\bin\bash")
            .missing(r"C:\bin\sh")
            .missing(r"C:\bin\zsh");
        let budget = EvidenceBudget::after(crate::REPLAY_EVIDENCE_BUDGET)
            .with_observations(Arc::new(host_fs));
        let host = CodexWindowsShellHost {
            codex_powershell_path: ObservedEnvValue::Value(
                r"C:\Program Files\Codex\resources\powershell.exe".into(),
            ),
            path: ObservedEnvValue::Value(r"C:\Windows\System32".into()),
            pathext: ObservedEnvValue::Unset,
        };
        let launches = resolve_codex_windows_shell_launches(
            "git status",
            r"C:\workspace\project",
            &host,
            &budget,
        );
        assert_eq!(
            labels(&launches),
            vec![
                "powershell.exe -Command",
                "powershell.exe -NoProfile -Command",
                "cmd.exe /c",
            ]
        );
    }
}
