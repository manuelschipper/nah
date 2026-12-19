#![allow(
    clippy::disallowed_macros,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use nah_cli::DecisionResult;
use nah_proto::ctx::{AbsolutePath, Ctx, GuardSettings, Platform, RuleSwitch, SchemaVersion};
use nah_proto::decision::{CheckFailure, Verdict};
use nah_proto::effects::{
    EffectCall, EffectFact, EffectResource, FactPayload, FilesystemOperation, Knowledge,
};
use nah_proto::observation::{
    EnvObservation, Observation, ObservationFact, ObservationQuery, ObservationRequest,
    ObservationValue, Observed,
};
use nah_proto::tool::ToolCallInput;
use serde::Deserialize;

#[cfg(unix)]
#[path = "../../../../test-support/executable.rs"]
mod executable;
#[cfg(unix)]
pub(crate) use executable::write_test_executable;

/// What `nah decide` printed, read as an outside tool reads the contract:
/// unknown fields are ignored and codes are open strings.
#[derive(Debug, Deserialize)]
pub struct DecideReply {
    verdict: Verdict,
    reason: String,
    cause: Option<String>,
    rules: Vec<DecideReplyRule>,
    failures: Vec<CheckFailure>,
    nap: serde_json::Value,
    id: String,
}

#[derive(Debug, Deserialize)]
pub struct DecideReplyRule {
    pub id: String,
}

impl DecideReply {
    pub fn verdict(&self) -> Verdict {
        self.verdict
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }

    pub fn cause(&self) -> Option<&str> {
        self.cause.as_deref()
    }

    pub fn rules(&self) -> &[DecideReplyRule] {
        &self.rules
    }

    pub fn failures(&self) -> &[CheckFailure] {
        &self.failures
    }

    pub fn nap(&self) -> &serde_json::Value {
        &self.nap
    }

    pub fn id(&self) -> &str {
        &self.id
    }
}

/// Gives an operator command terminal stdin and stdout while preserving its
/// output for assertions. Machine-facing calls keep using pipes.
pub(crate) fn operator_output(command: &mut Command) -> std::process::Output {
    use std::io::Read;

    let (mut master, slave) = operator_terminal();
    command
        .stdin(slave.try_clone().unwrap())
        .stdout(slave)
        .stderr(Stdio::piped());
    let child = command.spawn().unwrap();
    // Release the slave handles retained by Command so the master reaches EOF.
    command.stdin(Stdio::null()).stdout(Stdio::null());
    let mut stdout = Vec::new();
    match master.read_to_end(&mut stdout) {
        Ok(_) => {}
        // Linux signals the last slave closing with EIO.
        Err(error) if cfg!(unix) && error.raw_os_error() == Some(5) => {}
        Err(error) => panic!("read operator terminal: {error}"),
    }
    let mut output = child.wait_with_output().unwrap();
    output.stdout = stdout;
    output
}

#[cfg(unix)]
pub(crate) fn operator_terminal() -> (std::fs::File, std::fs::File) {
    use std::os::unix::ffi::OsStrExt;

    let master = rustix::pty::openpt(rustix::pty::OpenptFlags::RDWR).unwrap();
    rustix::pty::grantpt(&master).unwrap();
    rustix::pty::unlockpt(&master).unwrap();
    let name = rustix::pty::ptsname(&master, Vec::new()).unwrap();
    let slave = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(std::ffi::OsStr::from_bytes(name.to_bytes()))
        .unwrap();
    let mut termios = rustix::termios::tcgetattr(&slave).unwrap();
    termios.make_raw();
    rustix::termios::tcsetattr(&slave, rustix::termios::OptionalActions::Now, &termios).unwrap();
    (master.into(), slave)
}

#[cfg(windows)]
pub(crate) fn operator_terminal() -> (std::fs::File, std::fs::File) {
    use std::io::IsTerminal;
    use std::os::windows::io::FromRawHandle;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows_sys::Win32::System::Pipes::CreateNamedPipeW;

    static NEXT: AtomicUsize = AtomicUsize::new(0);
    // Rust recognizes MSYS-style named pipes as terminal handles on Windows.
    let name = format!(
        r"\\.\pipe\msys-nah-{}-pty{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let wide = name.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
    // SAFETY: the name is NUL-terminated and the security attributes are absent.
    let handle = unsafe {
        CreateNamedPipeW(
            wide.as_ptr(),
            PIPE_ACCESS_DUPLEX,
            0,
            1,
            65536,
            65536,
            0,
            std::ptr::null(),
        )
    };
    assert_ne!(handle, INVALID_HANDLE_VALUE);
    // SAFETY: CreateNamedPipeW returned an owned handle, transferred once.
    let master = unsafe { std::fs::File::from_raw_handle(handle) };
    let slave = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(name)
        .unwrap();
    assert!(slave.is_terminal());
    (master, slave)
}

/// Resolves temp paths without exposing Windows device-namespace paths.
pub(crate) fn test_temp_path(path: &Path) -> std::path::PathBuf {
    #[cfg(windows)]
    {
        let path = std::fs::canonicalize(path).unwrap();
        std::path::PathBuf::from(nah_observe::normalize_windows_observed_path(
            path.to_str().unwrap(),
        ))
    }
    #[cfg(not(windows))]
    {
        std::fs::canonicalize(path).unwrap()
    }
}

pub(crate) fn absolute(path: &Path) -> AbsolutePath {
    let path = path.to_str().unwrap();
    #[cfg(windows)]
    let path = nah_observe::normalize_windows_observed_path(path);
    AbsolutePath::new(host_platform(), path).unwrap()
}

pub(crate) const fn host_platform() -> Platform {
    if cfg!(target_os = "windows") {
        Platform::Windows
    } else if cfg!(target_os = "macos") {
        Platform::Macos
    } else {
        Platform::Linux
    }
}

pub(crate) fn bash_path(path: &Path) -> String {
    format!("'{}'", path.to_string_lossy().replace('\\', "/"))
}

pub(crate) fn ctx(home: &Path) -> Ctx {
    settings_ctx(home, nah_cli::all_rules_enabled())
}

pub(crate) fn settings_ctx(home: &Path, settings: GuardSettings) -> Ctx {
    Ctx::new(host_platform(), absolute(home), settings).unwrap()
}

pub(crate) fn factory_ctx(home: &Path) -> Ctx {
    settings_ctx(home, GuardSettings::default())
}

/// Every rule off, with each listed rule switched on or off.
pub(crate) fn only_rules(rules: &[(&str, bool)]) -> GuardSettings {
    with_rules(nah_cli::all_rules_disabled(), rules)
}

/// `settings` with each listed rule switched on or off.
pub(crate) fn with_rules(mut settings: GuardSettings, rules: &[(&str, bool)]) -> GuardSettings {
    for (rule, on) in rules {
        settings.set_rule(rule, Some(RuleSwitch::of(*on)));
    }
    settings
}

pub(crate) fn call(tool: &str, input: serde_json::Value, cwd: &Path) -> ToolCallInput {
    ToolCallInput::new(SchemaVersion::V1, tool, input, cwd.to_str().unwrap(), None).unwrap()
}

std::thread_local! {
    static GIT_CONFIG_HOME: tempfile::TempDir = tempfile::tempdir().expect("test Git config home");
}

/// Keep the fixture Git and the Git started by Nah on the same configuration.
pub(crate) fn isolated_command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut command = Command::new(program);
    command
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("GIT_CONFIG")
        .env_remove("GIT_CONFIG_COUNT")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_CONFIG_SYSTEM");
    // Git discovers git/ignore and git/attributes even with no global config.
    GIT_CONFIG_HOME.with(|home| {
        command.env("XDG_CONFIG_HOME", home.path());
    });
    command
}

pub(crate) fn git_command() -> Command {
    let mut command = isolated_command("git");
    command.args([
        "-c",
        "user.name=nah test",
        "-c",
        "user.email=nah@example.invalid",
    ]);
    command
}

pub(crate) fn nah_command() -> Command {
    isolated_command(env!("CARGO_BIN_EXE_nah"))
}

pub(crate) fn git(directory: &Path, args: &[&str]) {
    let status = git_command()
        .arg("-C")
        .arg(directory)
        .args(args)
        .status()
        .expect("run git");
    assert!(status.success(), "git {args:?}");
}

pub(crate) fn repo(temp: &Path) -> std::path::PathBuf {
    let repo = temp.join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q"]);
    std::fs::create_dir(repo.join("src")).unwrap();
    std::fs::write(repo.join("src/lib.rs"), "pub fn demo() {}\n").unwrap();
    std::fs::write(
        repo.join("package.json"),
        r#"{"scripts":{"clean":"rm -rf dist"}}"#,
    )
    .unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-qm", "fixture"]);
    repo
}

/// A repository like [`repo`] that holds what a Git discard destroys: an
/// uncommitted edit to a tracked file, an untracked file and a stash entry.
/// Nah delegates a discard in a repository it observes to hold none of these.
pub(crate) fn repo_with_work(temp: &Path) -> std::path::PathBuf {
    let repo = repo(temp);
    std::fs::write(repo.join("src/lib.rs"), "pub fn stashed() {}\n").unwrap();
    git(&repo, &["stash", "-q"]);
    std::fs::write(repo.join("src/lib.rs"), "pub fn edited() {}\n").unwrap();
    std::fs::write(repo.join("notes.md"), "draft\n").unwrap();
    repo
}

/// Runs the built `nah` binary in `cwd` with `home` as its only user home,
/// optionally feeding `stdin`.
pub(crate) fn nah(
    home: &std::path::Path,
    cwd: &std::path::Path,
    args: &[&str],
    stdin: Option<&str>,
) -> std::process::Output {
    let mut command = nah_command();
    command
        .args(args)
        .current_dir(cwd)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env_remove("XDG_CONFIG_HOME")
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if matches!(
        args,
        ["guard" | "rule", "off", ..]
            | ["rule", "advice", "set" | "clear", ..]
            | ["guards", "reset"]
    ) && !args.contains(&"--help")
    {
        return operator_output(&mut command);
    }
    let mut child = command.spawn().unwrap();
    if let Some(input) = stdin {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
    }
    child.wait_with_output().unwrap()
}

/// Every filesystem access the engine's evidence states, with the fact and the
/// resource it targets. Empty when the decision carries no evidence.
pub(crate) fn filesystem_accesses(
    result: &DecisionResult,
) -> Vec<(FilesystemOperation, &EffectResource, &EffectFact)> {
    let Some(Ok(evidence)) = result.guard_evidence() else {
        return Vec::new();
    };
    let graph = evidence.graph();
    graph
        .facts
        .iter()
        .filter_map(|fact| match &fact.payload {
            FactPayload::FilesystemAccess {
                operation, target, ..
            } => graph
                .resources
                .iter()
                .find(|resource| resource.id == *target)
                .map(|resource| (*operation, resource, fact)),
            _ => None,
        })
        .collect()
}

/// The path a filesystem resource names, when the producer knows it.
pub(crate) fn resource_path(resource: &EffectResource) -> Option<&str> {
    match &resource.identity.name {
        Knowledge::Known(name) => Some(name.as_str()),
        Knowledge::Unknown => None,
    }
}

pub(crate) fn has_filesystem_access(
    result: &DecisionResult,
    operation: FilesystemOperation,
    path: &str,
) -> bool {
    filesystem_accesses(result)
        .iter()
        .any(|(actual, resource, _)| *actual == operation && resource_path(resource) == Some(path))
}

/// The invocations the engine's evidence names, in graph order.
pub(crate) fn calls(result: &DecisionResult) -> &[EffectCall] {
    match result.guard_evidence() {
        Some(Ok(evidence)) => &evidence.graph().calls,
        _ => &[],
    }
}

/// The facts the evidence states, for assertion messages.
pub(crate) fn facts(result: &DecisionResult) -> &[EffectFact] {
    match result.guard_evidence() {
        Some(Ok(evidence)) => &evidence.graph().facts,
        _ => &[],
    }
}

/// Whether `interpreter` can run a generated JavaScript plugin here. A
/// developer machine without it skips the plugin's behavior checks. CI sets
/// `CI`, and there a missing interpreter fails the test, so the plugin never
/// ships unexercised behind a passing run. Only the plugin tests that run on
/// Unix-like hosts call it.
#[cfg(not(windows))]
pub(crate) fn interpreter_available(interpreter: &str) -> bool {
    let available = Command::new(interpreter).arg("--version").output().is_ok();
    assert!(
        available || std::env::var_os("CI").is_none(),
        "{interpreter} is not installed, and CI must run the plugin tests that need it"
    );
    available
}

/// The directory holding a stand-in for OpenClaw's CLI, written under
/// `home`: `openclaw_cli_stand_in.mjs`, a Node script that keeps
/// `~/.openclaw/openclaw.json`, the plugin install record and the Gateway's
/// plugin state the way OpenClaw's commands nah runs leave them, and appends
/// each call to `~/.openclaw/stand-in-calls`.
#[cfg(unix)]
pub(crate) fn openclaw_cli_stand_in(home: &Path) -> std::path::PathBuf {
    let bin = home.join("openclaw-stand-in");
    if !bin.exists() {
        std::fs::create_dir_all(&bin).unwrap();
        write_test_executable(
            &bin.join("openclaw"),
            include_str!("openclaw_cli_stand_in.mjs").as_bytes(),
            0o755,
        );
    }
    bin
}

/// A PATH that finds the stand-in for OpenClaw's CLI first.
#[cfg(unix)]
pub(crate) fn openclaw_cli_path(home: &Path) -> std::ffi::OsString {
    let mut path = openclaw_cli_stand_in(home).into_os_string();
    path.push(":");
    path.push(std::env::var_os("PATH").unwrap_or_default());
    path
}

/// A PATH a test owns: an empty `decoy` directory a test may fill with
/// another `nah`, then a stand-in `nah` at the home's standard install
/// location, then stand-ins for the `launchers` its commands run through.
/// Launchers are not source a search could read, so their basename models
/// describe them.
pub fn search_path(home: &Path, launchers: &[&str]) -> String {
    let installed = home.join(".local/bin");
    let tools = home.join("tools");
    std::fs::create_dir_all(&installed).unwrap();
    std::fs::create_dir_all(&tools).unwrap();
    let stubs = std::iter::once((installed.join("nah"), &b"#!/bin/sh\n"[..])).chain(
        launchers
            .iter()
            .map(|name| (tools.join(name), &b"\x7fELF\xff"[..])),
    );
    for (path, bytes) in stubs {
        std::fs::write(&path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
    std::env::join_paths([home.join("decoy"), installed, tools])
        .unwrap()
        .into_string()
        .unwrap()
}

/// Observes the fixture in a child process with isolated Git settings.
pub fn fulfill_observation(request: &ObservationRequest) -> Result<Observation, String> {
    observe_in(request, None)
}

/// Supplies Git's default configuration discovery from an empty fixture home.
pub fn observe_git_fixture(request: &ObservationRequest) -> Result<Observation, String> {
    GIT_CONFIG_HOME.with(|home| observe_with_home(home.path(), request))
}

fn observe_in(request: &ObservationRequest, home: Option<&Path>) -> Result<Observation, String> {
    let result = tempfile::NamedTempFile::new().map_err(|error| error.to_string())?;
    let mut command = isolated_command(std::env::current_exe().map_err(|error| error.to_string())?);
    if let Some(home) = home {
        command
            .env("HOME", home)
            .env("USERPROFILE", home)
            .env_remove("GIT_CONFIG_GLOBAL")
            .env_remove("XDG_CONFIG_HOME");
    }
    let mut child = command
        .args(["--exact", "support::observe_fixture", "--ignored"])
        .env("NAH_TEST_OBSERVATION_RESULT", result.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| error.to_string())?;
    serde_json::to_writer(child.stdin.take().unwrap(), request)
        .map_err(|error| error.to_string())?;
    let output = child
        .wait_with_output()
        .map_err(|error| error.to_string())?;
    if !output.status.success() {
        return Err(format!("fixture observation failed: {output:?}"));
    }
    serde_json::from_reader(result.reopen().map_err(|error| error.to_string())?)
        .map_err(|error| error.to_string())
}

#[test]
#[ignore = "subprocess entry point for fixture observation"]
fn observe_fixture() {
    let Some(result) = std::env::var_os("NAH_TEST_OBSERVATION_RESULT") else {
        return;
    };
    let request = serde_json::from_reader(std::io::stdin().lock()).unwrap();
    let observation =
        nah_observe::fulfill_with_git_timeout(&request, nah_observe::TEST_GIT_TIMEOUT).unwrap();
    serde_json::to_writer(std::fs::File::create(result).unwrap(), &observation).unwrap();
}

/// Supplies the executable search path for a test's commands.
pub fn observe_with_path(path: &str, request: &ObservationRequest) -> Result<Observation, String> {
    observe_with_environment(&[("PATH", path)], request)
}

/// Supplies selected environment values for the modeled commands.
pub fn observe_with_environment(
    environment: &[(&str, &str)],
    request: &ObservationRequest,
) -> Result<Observation, String> {
    let observation = fulfill_observation(request)?;
    let facts = observation
        .facts()
        .iter()
        .map(|fact| {
            let fixture_value = match fact.query() {
                ObservationQuery::Env { name, .. } => environment
                    .iter()
                    .find_map(|(key, value)| (*key == name).then_some(*value)),
                _ => None,
            };
            let value = match fixture_value {
                Some(text) => ObservationValue::Env {
                    observed: Observed::Ok {
                        value: EnvObservation::Value {
                            text: text.to_owned(),
                        },
                    },
                },
                None => fact.value().clone(),
            };
            ObservationFact::new(fact.query().clone(), value).unwrap()
        })
        .collect();
    Ok(Observation::new(request.version(), request.request_id(), facts).unwrap())
}

/// Observes the fixture with the home its test supplied.
pub fn observe_with_home(home: &Path, request: &ObservationRequest) -> Result<Observation, String> {
    observe_in(request, Some(home))
}

/// Writes an active nap signed with a fixed key, as nap file `version`
/// writes it: 3 is the current format, 2 is nah 1.x. `mode` is the stored
/// JSON mode: `"self-protection"`, `"all"`, or `{"guards": [...]}`.
pub(crate) fn write_signed_nap(
    home: &Path,
    version: u32,
    mode: serde_json::Value,
    started_at: u64,
    expires_at: u64,
) {
    const KEY: [u8; 32] = [0x5a; 32];

    let directory = home.join(".nah");
    std::fs::create_dir_all(&directory).unwrap();
    let key_path = directory.join("nap.key");
    std::fs::write(&key_path, KEY).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    use hmac::Mac;

    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(&KEY).unwrap();
    mac.update(b"nah nap state v2\0");
    mac.update(&version.to_be_bytes());
    if let Some(guards) = mode["guards"].as_array() {
        mac.update(&[2]);
        mac.update(&(guards.len() as u64).to_be_bytes());
        for guard in guards {
            let guard = guard.as_str().unwrap();
            mac.update(&(guard.len() as u64).to_be_bytes());
            mac.update(guard.as_bytes());
        }
    } else {
        mac.update(&[if mode == "self-protection" { 0 } else { 1 }]);
    }
    mac.update(&started_at.to_be_bytes());
    mac.update(&expires_at.to_be_bytes());
    let bytes = mac.finalize().into_bytes();
    let mut tag = [0; 32];
    tag.copy_from_slice(&bytes);
    std::fs::write(
        directory.join("nap.json"),
        serde_json::json!({
            "v": version,
            "mode": mode,
            "started_at": started_at,
            "expires_at": expires_at,
            "mac": tag,
        })
        .to_string(),
    )
    .unwrap();
}
