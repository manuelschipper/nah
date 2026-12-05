//! Installs and removes nah's managed OpenClaw plugin.
//!
//! OpenClaw's Gateway starts a plugin it does not bundle only when
//! `openclaw.json` explicitly enables it (`plugins.entries.nah.enabled` or
//! `plugins.allow`), and it knows where a local plugin came from only through
//! an install record in its state database. nah writes its plugin under
//! `~/.openclaw/nah-plugin`, outside OpenClaw's install targets in
//! `extensions/`, and then records it through OpenClaw's
//! documented route for a local plugin, `openclaw plugins install --link`,
//! which writes the install record, the `plugins.load.paths` entry, the
//! enabled entry and any allowlist entry. OpenClaw's CLI owns `openclaw.json`
//! and its state database; nah writes neither itself. Status asks the same
//! CLI for its report on the plugin. The route needs OpenClaw 2026.9.2 or
//! later, the first release whose install records give a local plugin the
//! `origin-path` trust; 2026.8.33 to 2026.8.35 lack it too.

mod openclaw_cli;
mod prior_plugin_policy;

use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use openclaw_cli::OpenClawCli;
use prior_plugin_policy::PriorPluginPolicy;

use nah_proto::ctx::AbsolutePath;
use serde_json::{Value, json};

use crate::{hook_adapter, live_state, runtime::FailurePolicy};

use super::hook_paths::reject_hook_path_symlink;
use super::javascript_bridge::{
    javascript_decision_bridge, javascript_hook_program, javascript_report_bridge,
    unrecorded_delegated_failure_message,
};
use super::runtime::previous_hook_programs;
use super::{RuntimeHookInspection, RuntimeHookStatus, RuntimeMutation};

const MARKER: &str = "// Managed by nah.";

/// The plugin id nah's manifest declares, which OpenClaw's config keys on.
const PLUGIN_ID: &str = "nah";

pub(crate) fn mutate_openclaw_hook(
    install: bool,
    policy: FailurePolicy,
) -> Result<RuntimeMutation, String> {
    let platform = live_state::host_platform();
    let (path, replaced_programs) = if unsupported_environment() {
        Err("custom-openclaw-home-unsupported".to_owned())
    } else {
        live_state::session_home(platform).and_then(|home| {
            if install {
                let executable = std::env::current_exe()
                    .map_err(|_| "nah-executable-path-unavailable".to_owned())?;
                install_openclaw_plugin(&home, &executable, policy)
            } else {
                uninstall_openclaw_plugin(&home).map(|path| (path, Vec::new()))
            }
        })
    }?;
    // OpenClaw's plugin commands apply to a running Gateway themselves, and a
    // stopped one loads the change when it starts.
    let mut mutation = RuntimeMutation::new(install, "OpenClaw plugin", path, None);
    mutation.replaced_programs = replaced_programs;
    Ok(mutation)
}

pub(crate) fn openclaw_hook_status(home: &AbsolutePath) -> Result<RuntimeHookInspection, String> {
    if unsupported_environment() {
        return Err("custom-openclaw-home-unsupported".into());
    }
    let paths = OpenClawHookPaths::new(home);
    paths.reject_state_symlink()?;
    let current = paths.plugin.validate_target()?;
    let legacy = paths.legacy_plugin.validate_target()?;
    let backup = paths.legacy_backup.validate_target()?;
    // A failed migration may have written new files without switching
    // OpenClaw to them. Preserve the old source's failure policy on retry.
    let plugin = if legacy {
        &paths.legacy_plugin
    } else if backup {
        &paths.legacy_backup
    } else if current {
        &paths.plugin
    } else {
        return Ok(RuntimeHookStatus::NotConfigured.into());
    };
    let executable =
        std::env::current_exe().map_err(|_| "nah-executable-path-unavailable".to_owned())?;
    let executable = executable
        .to_str()
        .ok_or_else(|| "invalid-nah-executable-path".to_owned())?;
    let current_module =
        std::fs::read_to_string(&plugin.module).map_err(|_| "openclaw-plugin-read-failed")?;
    let previous_programs = previous_hook_programs(
        javascript_hook_program(current_module.as_bytes()),
        Path::new(executable),
    );
    let executable =
        serde_json::to_string(executable).map_err(|_| "invalid-nah-executable-path".to_owned())?;
    let files_current =
        read_json(&plugin.package)? == package() && read_json(&plugin.manifest)? == manifest();
    let current_policy = [FailurePolicy::Delegate, FailurePolicy::Block]
        .into_iter()
        .find(|policy| {
            files_current && current_module == openclaw_plugin_source(&executable, *policy)
        });
    // Current files count only once OpenClaw reports it loads them. A CLI
    // that cannot answer leaves the plugin unconfirmed, keeping its policy.
    let loaded = || {
        current
            && !legacy
            && !backup
            && OpenClawCli::locate()
                .and_then(|cli| cli.plugin_report(PLUGIN_ID))
                .is_ok_and(|report| openclaw_loads_plugin(&report, &plugin.directory))
    };
    Ok(RuntimeHookInspection::new(
        match current_policy {
            Some(FailurePolicy::Delegate) if loaded() => RuntimeHookStatus::WiringCurrent,
            Some(FailurePolicy::Block) if loaded() => RuntimeHookStatus::WiringCurrentFailClosed,
            Some(policy) => RuntimeHookStatus::stale(policy),
            None => {
                let strict = current_module
                    .contains(r#"nahExecutable, ["hook", "openclaw", "run", "--fail-closed"]"#);
                let delegate =
                    current_module.contains(r#"nahExecutable, ["hook", "openclaw", "run"]"#);
                RuntimeHookStatus::stale(if strict && !delegate {
                    FailurePolicy::Block
                } else {
                    FailurePolicy::Delegate
                })
            }
        },
        previous_programs,
    ))
}

/// Whether nah's plugin files are under `home`, as self-protection asks on
/// every hook call. Unlike status, it does not ask OpenClaw's CLI, which is
/// too slow for that.
pub(crate) fn openclaw_hook_installed(home: &AbsolutePath) -> bool {
    let paths = OpenClawHookPaths::new(home);
    !unsupported_environment()
        && paths.reject_state_symlink().is_ok()
        && [&paths.plugin, &paths.legacy_plugin, &paths.legacy_backup]
            .iter()
            .any(|plugin| plugin.validate_target() == Ok(true))
}

/// The plugin, OpenClaw's config, and the state database holding OpenClaw's
/// install record for it, with SQLite's write-ahead log and shared memory.
/// nah's record of the prior plugin policy is under `~/.nah`, which
/// self-protection covers on its own.
pub(crate) fn openclaw_self_protection_paths(home: &AbsolutePath) -> Result<Vec<PathBuf>, String> {
    if unsupported_environment() {
        return Err("custom-openclaw-home-unsupported".into());
    }
    let paths = OpenClawHookPaths::new(home);
    let database = paths.state.join("state");
    Ok(vec![
        paths.plugin.directory,
        paths.legacy_plugin.directory,
        paths.legacy_backup.directory,
        paths.config,
        database.join("openclaw.sqlite"),
        database.join("openclaw.sqlite-wal"),
        database.join("openclaw.sqlite-shm"),
    ])
}

fn unsupported_environment() -> bool {
    let custom_profile = std::env::var("OPENCLAW_PROFILE")
        .ok()
        .is_some_and(|profile| {
            !profile.trim().is_empty() && !profile.trim().eq_ignore_ascii_case("default")
        });
    [
        "OPENCLAW_HOME",
        "OPENCLAW_STATE_DIR",
        "OPENCLAW_CONFIG_PATH",
    ]
    .iter()
    .any(|name| std::env::var_os(name).is_some())
        || custom_profile
}

fn install_openclaw_plugin(
    home: &AbsolutePath,
    executable: &Path,
    policy: FailurePolicy,
) -> Result<(PathBuf, Vec<String>), String> {
    let paths = OpenClawHookPaths::new(home);
    let lock = acquire_openclaw_hook_lock(&paths)?;
    paths.reject_state_symlink()?;
    let current = paths.plugin.validate_target()?;
    let legacy = paths.legacy_plugin.validate_target()?;
    let backup = paths.legacy_backup.validate_target()?;
    if legacy && backup {
        return Err("openclaw-legacy-plugin-migration-conflict".into());
    }
    if !paths.state.exists() && paths.legacy_state.exists() {
        return Err("legacy-openclaw-state-unsupported".into());
    }
    let previous_programs = previous_hook_programs(
        [
            (&paths.plugin, current),
            (&paths.legacy_plugin, legacy),
            (&paths.legacy_backup, backup),
        ]
        .into_iter()
        .filter(|(_, exists)| *exists)
        .map(|(plugin, _)| std::fs::read(&plugin.module).map_err(|_| "openclaw-plugin-read-failed"))
        .collect::<Result<Vec<_>, _>>()?
        .iter()
        .filter_map(|bytes| javascript_hook_program(bytes)),
        executable,
    );
    std::fs::create_dir_all(&paths.state).map_err(|_| "openclaw-plugin-write-failed")?;
    paths.reject_state_symlink()?;

    std::fs::create_dir_all(&paths.plugin.directory).map_err(|_| "openclaw-plugin-write-failed")?;
    paths.plugin.reject_symlinks()?;
    save_source(&paths.plugin, executable, policy)?;
    paths.plugin.validate_owned_target()?;
    let cli = OpenClawCli::locate()?;
    PriorPluginPolicy::record_before_install(&cli, &paths.prior_policy)?;
    // OpenClaw validates even a linked source against its ordinary install
    // target (extensions/nah), in install mode even with --force. Vacate
    // that target atomically so a failed move or link cannot erase the old
    // plugin. Keep its bytes outside discovery until both commands succeed.
    if legacy {
        paths.legacy_plugin.move_to(&paths.legacy_backup)?;
    }
    // `--force` confirms the local source, which OpenClaw otherwise asks
    // about. The operator's install of nah's own plugin is the consent its
    // capability review asks for. Install keeps an `enabled: false` entry,
    // such as the one OpenClaw's uninstall leaves, so enable follows it.
    let linked = cli
        .run(&[
            OsStr::new("plugins"),
            OsStr::new("install"),
            OsStr::new("--link"),
            paths.plugin.directory.as_os_str(),
            OsStr::new("--force"),
            OsStr::new("--accept-capabilities"),
        ])
        .and_then(|()| {
            cli.run(&["plugins", "enable", PLUGIN_ID, "--accept-capabilities"].map(OsStr::new))
        });
    if legacy || backup {
        if let Err(error) = linked {
            if let Err(restore) = paths.legacy_backup.move_to(&paths.legacy_plugin) {
                return Err(format!(
                    "{error}; could not restore the legacy OpenClaw plugin ({restore}); retained at {}",
                    paths.legacy_backup.directory.display()
                ));
            }
            return Err(error);
        }
        paths.legacy_backup.remove()?;
    } else {
        linked?;
    }
    drop(lock);
    Ok((paths.plugin.directory, previous_programs))
}

fn uninstall_openclaw_plugin(home: &AbsolutePath) -> Result<PathBuf, String> {
    let paths = OpenClawHookPaths::new(home);
    let lock = acquire_openclaw_hook_lock(&paths)?;
    paths.reject_state_symlink()?;
    let current = paths.plugin.validate_target()?;
    let legacy = paths.legacy_plugin.validate_target()?;
    let backup = paths.legacy_backup.validate_target()?;
    // Only an install that recorded the prior policy told OpenClaw about the
    // plugin. OpenClaw's uninstall drops its record, the load path, nah's
    // entry and any allow or deny entry, and leaves `enabled: false`; nah
    // then puts back the policy the user had written, and removes its files.
    if let Some(prior) = PriorPluginPolicy::recorded(&paths.prior_policy)? {
        let cli = OpenClawCli::locate()?;
        cli.run(&["plugins", "uninstall", PLUGIN_ID, "--force", "--keep-files"].map(OsStr::new))?;
        prior.restore(&cli)?;
        std::fs::remove_file(&paths.prior_policy).map_err(|_| "openclaw-plugin-remove-failed")?;
    }
    if current {
        paths.plugin.remove()?;
    }
    if legacy {
        paths.legacy_plugin.remove()?;
    }
    if backup {
        paths.legacy_backup.remove()?;
    }
    drop(lock);
    Ok(if legacy && !current {
        paths.legacy_plugin.directory
    } else if backup && !current {
        paths.legacy_backup.directory
    } else {
        paths.plugin.directory
    })
}

struct OpenClawHookPaths {
    state: PathBuf,
    config: PathBuf,
    legacy_state: PathBuf,
    plugin: OpenClawPluginPaths,
    legacy_plugin: OpenClawPluginPaths,
    legacy_backup: OpenClawPluginPaths,
    lock: PathBuf,
    prior_policy: PathBuf,
}

impl OpenClawHookPaths {
    fn new(home: &AbsolutePath) -> Self {
        let home = PathBuf::from(home.as_str());
        let state = home.join(".openclaw");
        Self {
            plugin: OpenClawPluginPaths::new(state.join("nah-plugin")),
            legacy_plugin: OpenClawPluginPaths::new(state.join("extensions/nah")),
            legacy_backup: OpenClawPluginPaths::new(state.join("nah-plugin-legacy")),
            lock: home.join(".nah/openclaw-hook.lock"),
            prior_policy: home.join(".nah/openclaw-prior-plugin-policy.json"),
            legacy_state: home.join(".clawdbot"),
            config: state.join("openclaw.json"),
            state,
        }
    }

    fn reject_state_symlink(&self) -> Result<(), String> {
        reject_hook_path_symlink(&self.state, "openclaw-plugin-symlink-unsupported")
    }
}

fn acquire_openclaw_hook_lock(paths: &OpenClawHookPaths) -> Result<File, String> {
    let parent = paths
        .lock
        .parent()
        .ok_or_else(|| "invalid-openclaw-hook-lock-path".to_owned())?;
    std::fs::create_dir_all(parent).map_err(|_| "openclaw-hook-lock-failed")?;
    reject_hook_path_symlink(&paths.lock, "openclaw-hook-lock-failed")?;
    let mut options = OpenOptions::new();
    options.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options
        .open(&paths.lock)
        .map_err(|_| "openclaw-hook-lock-failed")?;
    file.lock().map_err(|_| "openclaw-hook-lock-failed")?;
    Ok(file)
}

/// The three files nah owns at a plugin location, including the backup of
/// the legacy source while a migration is in progress.
struct OpenClawPluginPaths {
    directory: PathBuf,
    package: PathBuf,
    manifest: PathBuf,
    module: PathBuf,
}

impl OpenClawPluginPaths {
    fn new(directory: PathBuf) -> Self {
        Self {
            package: directory.join("package.json"),
            manifest: directory.join("openclaw.plugin.json"),
            module: directory.join("index.js"),
            directory,
        }
    }

    fn reject_symlinks(&self) -> Result<(), String> {
        for path in [
            self.directory.parent().expect("plugin has a parent"),
            &self.directory,
            &self.package,
            &self.manifest,
            &self.module,
        ] {
            reject_hook_path_symlink(path, "openclaw-plugin-symlink-unsupported")?;
        }
        Ok(())
    }

    /// Whether this location contains nah's plugin. Refuses other files and
    /// symlinks before an install or uninstall can replace or remove them.
    fn validate_target(&self) -> Result<bool, String> {
        self.reject_symlinks()?;
        match std::fs::read_dir(&self.directory) {
            Ok(_) => self.validate_owned_target().map(|()| true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(_) => Err("openclaw-plugin-read-failed".into()),
        }
    }

    fn validate_owned_target(&self) -> Result<(), String> {
        let entries = std::fs::read_dir(&self.directory)
            .map_err(|_| "openclaw-plugin-read-failed")?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "openclaw-plugin-read-failed")?;
        if entries.iter().any(|entry| {
            !matches!(
                entry.file_name().to_str(),
                Some("package.json" | "openclaw.plugin.json" | "index.js")
            )
        }) {
            return Err("openclaw-plugin-not-owned".into());
        }
        let package = read_json(&self.package)?;
        let manifest = read_json(&self.manifest)?;
        let module =
            std::fs::read_to_string(&self.module).map_err(|_| "openclaw-plugin-read-failed")?;
        if package.pointer("/nah/managed") != Some(&Value::Bool(true))
            || manifest.get("id").and_then(Value::as_str) != Some("nah")
            || !module.starts_with(MARKER)
            || !module.contains(r#"["hook", "openclaw", "run""#)
        {
            return Err("openclaw-plugin-not-owned".into());
        }
        Ok(())
    }

    /// Rejects an existing destination, then renames the entire owned plugin.
    /// A failed rename leaves all three source files in place.
    fn move_to(&self, destination: &Self) -> Result<(), String> {
        self.reject_symlinks()?;
        self.validate_owned_target()?;
        destination.reject_symlinks()?;
        if destination
            .directory
            .try_exists()
            .map_err(|_| "openclaw-legacy-plugin-move-failed")?
        {
            return Err("openclaw-legacy-plugin-migration-conflict".into());
        }
        std::fs::rename(&self.directory, &destination.directory)
            .map_err(|_| "openclaw-legacy-plugin-move-failed".into())
    }

    fn remove(&self) -> Result<(), String> {
        self.reject_symlinks()?;
        self.validate_owned_target()?;
        for path in [&self.package, &self.manifest, &self.module] {
            std::fs::remove_file(path).map_err(|_| "openclaw-plugin-remove-failed")?;
        }
        std::fs::remove_dir(&self.directory).map_err(|_| "openclaw-plugin-remove-failed".into())
    }
}

/// Whether OpenClaw's report on its plugin `nah` shows it loading from the
/// folder `plugin`: an install record for that local path, which OpenClaw
/// trusts as `origin-path` (no local plugin is trusted as official), the
/// explicit enablement Gateway startup requires of a plugin it does not
/// bundle, the module loaded with its `before_tool_call` hook, and, when a
/// Gateway answered, that Gateway running it.
fn openclaw_loads_plugin(report: &Value, plugin: &Path) -> bool {
    let plugin = std::fs::canonicalize(plugin).ok();
    let names_plugin = |path: &Value| {
        plugin.is_some()
            && path
                .as_str()
                .and_then(|path| std::fs::canonicalize(path).ok())
                == plugin
    };
    let record = &report["plugin"];
    let install = &report["install"];
    record["trust"]["reason"] == "origin-path"
        && names_plugin(&record["rootDir"])
        && install["source"] == "path"
        && (names_plugin(&install["installPath"]) || names_plugin(&install["sourcePath"]))
        && record["enabled"] == true
        && record["explicitlyEnabled"] == true
        && record["status"] == "loaded"
        && report["typedHooks"]
            .as_array()
            .is_some_and(|hooks| hooks.iter().any(|hook| hook["name"] == "before_tool_call"))
        && (report["gatewayRuntime"].is_null() || report["gatewayRuntime"]["state"] == "active")
}

fn read_json(path: &Path) -> Result<Value, String> {
    let bytes = std::fs::read(path).map_err(|_| "openclaw-plugin-read-failed")?;
    serde_json::from_slice(&bytes).map_err(|_| "openclaw-plugin-not-owned".into())
}

fn save_source(
    plugin: &OpenClawPluginPaths,
    executable: &Path,
    policy: FailurePolicy,
) -> Result<(), String> {
    let executable = executable
        .to_str()
        .ok_or_else(|| "invalid-nah-executable-path".to_owned())?;
    let executable =
        serde_json::to_string(executable).map_err(|_| "invalid-nah-executable-path".to_owned())?;
    std::fs::write(
        &plugin.package,
        serde_json::to_vec_pretty(&package()).map_err(|_| "openclaw-plugin-write-failed")?,
    )
    .map_err(|_| "openclaw-plugin-write-failed")?;
    std::fs::write(
        &plugin.manifest,
        serde_json::to_vec_pretty(&manifest()).map_err(|_| "openclaw-plugin-write-failed")?,
    )
    .map_err(|_| "openclaw-plugin-write-failed")?;
    std::fs::write(&plugin.module, openclaw_plugin_source(&executable, policy))
        .map_err(|_| "openclaw-plugin-write-failed".to_owned())
}

fn package() -> Value {
    json!({
        "name":"nah",
        "version":"1.0.0",
        "type":"module",
        "openclaw":{"extensions":["./index.js"]},
        "nah":{"managed":true}
    })
}

fn manifest() -> Value {
    json!({
        "id":"nah",
        "name":"nah",
        "description":"Guards OpenClaw tool calls with nah policy.",
        "activation":{"onStartup":true},
        "configSchema":{"type":"object","additionalProperties":false,"properties":{}}
    })
}

fn openclaw_plugin_source(executable: &str, policy: FailurePolicy) -> String {
    let bridge = javascript_decision_bridge(executable, "openclaw", policy);
    let report = javascript_report_bridge(executable, "openclaw");
    // What happens when nah dies or times out before answering follows the
    // policy: fail-open lets the call run, as in 1.x; fail-closed blocks it.
    let failure = if policy == FailurePolicy::Block {
        let message = serde_json::to_string(hook_adapter::BLOCK_FAILURE_MESSAGE)
            .expect("a string serializes");
        format!(
            r#"api.logger?.warn?.({message});
        return {{ block: true, blockReason: {message} }};"#
        )
    } else {
        let message = unrecorded_delegated_failure_message();
        format!(
            r#"api.logger?.warn?.({message});
        return undefined;"#
        )
    };
    format!(
        r#"{MARKER}
import {{ spawn }} from "node:child_process";
import {{ resolve as resolvePath }} from "node:path";
import {{ definePluginEntry }} from "openclaw/plugin-sdk/plugin-entry";

{bridge}
{report}
export default definePluginEntry({{
  id: "nah",
  name: "nah",
  description: "Guards OpenClaw tool calls with nah policy.",
  register(api) {{
    const workingDirectory = (event, context) => {{
      if (typeof context.agentId !== "string" || !context.agentId) {{
        throw new Error("OpenClaw agent workspace unavailable");
      }}
      const workspace = api.runtime.agent.resolveAgentWorkspaceDir(
        api.runtime.config.current(),
        context.agentId,
      );
      const workdir = event.toolName === "exec" ? event.params.workdir : undefined;
      return typeof workdir === "string" && workdir.length
        ? resolvePath(workspace, workdir)
        : workspace;
    }};
    // Guidance for the active run, or the log where the run takes none.
    const tell = async (context, text) => {{
      try {{
        const steered = await api.session.workflow.steerActiveRun({{
          sessionKey: context.sessionKey,
          text,
        }});
        if (steered?.steered) return;
      }} catch {{}}
      api.logger?.info?.(text);
    }};
    api.on("before_tool_call", async (event, context) => {{
      try {{
        const result = await decide({{
          tool_name: event.toolName,
          tool_input: event.params,
          tool_kind: event.toolKind,
          tool_input_kind: event.toolInputKind,
          derived_paths: event.derivedPaths,
          cwd: workingDirectory(event, context),
          session_id: context.sessionId,
          tool_use_id: event.toolCallId,
        }});
        if (result.evaluation_failed) {{
          api.logger?.warn?.(result.reason);
        }}
        if (result.block) return {{ block: true, blockReason: result.reason }};
        if (typeof result.note === "string") await tell(context, result.note);
      }} catch {{
        {failure}
      }}
    }}, {{ priority: -1000, timeoutMs: 6000 }});
    const ended = (event) =>
      event.toolName === "exec" || event.toolName === "bash"
        ? ["completed", "failed"].includes(event.result?.details?.status)
        : event.result !== undefined || event.error !== undefined;
    api.on("after_tool_call", async (event, context) => {{
      try {{
        await report({{
          hook_event_name: typeof event.error === "string" ? "PostToolUseFailure" : "PostToolUse",
          tool_name: event.toolName,
          tool_input: event.params,
          tool_kind: context.toolKind,
          tool_input_kind: context.toolInputKind,
          cwd: workingDirectory(event, context),
          session_id: context.sessionId,
          // Only an ended call settles: an event with neither a result nor
          // an error is no evidence of what ran, and an exec returns a
          // running handle (`details.status` "running") or a pending
          // approval before its command ends.
          tool_use_id: ended(event) ? event.toolCallId : undefined,
        }});
      }} catch {{}}
    }});
  }},
}});
"#
    )
}
