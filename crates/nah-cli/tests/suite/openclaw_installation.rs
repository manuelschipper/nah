#![cfg(unix)]
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use crate::support;

#[cfg(unix)]
use std::process::Command;

#[cfg(unix)]
use serde_json::{Value, json};
#[cfg(unix)]
use support::repo;

/// Runs nah in `home` with `PATH` set to `path`, through an operator
/// terminal where the command needs one.
#[cfg(unix)]
fn nah_in_home(
    home: &std::path::Path,
    path: &std::ffi::OsStr,
    args: &[&str],
) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_nah"));
    command
        .args(args)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("PATH", path)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("OPENCLAW_HOME")
        .env_remove("OPENCLAW_STATE_DIR")
        .env_remove("OPENCLAW_CONFIG_PATH")
        .env_remove("OPENCLAW_PROFILE");
    if args.contains(&"uninstall") || args.contains(&"--fail-open") {
        support::operator_output(&mut command)
    } else {
        command.output().unwrap()
    }
}

/// Makes every login shell's startup files in `home` set `PATH` to `path`,
/// as an account's own profile does.
#[cfg(unix)]
fn login_shell_path_in_home(home: &std::path::Path, path: &std::ffi::OsStr) {
    let profile = format!("export PATH='{}'\n", path.to_str().unwrap());
    for file in [".bash_profile", ".zprofile", ".profile"] {
        std::fs::write(home.join(file), &profile).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn install_records_the_plugin_with_openclaw_and_status_reads_its_report() {
    use std::os::unix::fs::symlink;

    if !support::interpreter_available("node") {
        return;
    }
    let home_temp = tempfile::tempdir().unwrap();
    // macOS temp directories sit under a symlinked /var, and nah
    // resolves paths before matching them
    let home = std::fs::canonicalize(home_temp.path()).unwrap();
    let home = home.as_path();
    let state = home.join(".openclaw");
    let config = state.join("openclaw.json");
    let record = state.join("stand-in-install-record.json");
    let gateway = state.join("stand-in-gateway.json");
    let calls = state.join("stand-in-calls");
    let plugin = state.join("nah-plugin");
    let legacy_plugin = state.join("extensions/nah");
    let openclaw_path = support::openclaw_cli_path(home);
    let run = |args: &[&str]| nah_in_home(home, &openclaw_path, args);
    let status = || String::from_utf8(run(&["hook", "openclaw", "status"]).stdout).unwrap();
    let calls_made = || std::fs::read_to_string(&calls).unwrap_or_default();
    let read_config = || serde_json::from_slice::<Value>(&std::fs::read(&config).unwrap()).unwrap();

    // `sudo ... --user NAME` runs with PATH=/usr/bin:/bin, so OpenClaw's CLI
    // is found on the PATH the account's login shell sets. An account whose
    // login shell does not reach it gets a clear refusal.
    let minimal_path: &std::ffi::OsStr = "/usr/bin:/bin".as_ref();
    login_shell_path_in_home(home, minimal_path);
    let without_cli = nah_in_home(
        home,
        minimal_path,
        &["hook", "openclaw", "install", "--fail-closed"],
    );
    assert!(!without_cli.status.success());
    assert!(String::from_utf8_lossy(&without_cli.stderr).contains("openclaw-cli-not-found"));
    assert!(status().contains("reinstall required"));
    let node = Command::new("/bin/sh")
        .args(["-c", "command -v node"])
        .output()
        .unwrap();
    let node_dir = std::path::Path::new(String::from_utf8(node.stdout).unwrap().trim())
        .parent()
        .unwrap()
        .to_owned();
    let mut login_path = support::openclaw_cli_stand_in(home).into_os_string();
    login_path.push(format!(":{}:/usr/bin:/bin", node_dir.display()));
    login_shell_path_in_home(home, &login_path);
    std::fs::remove_file(&calls).unwrap();

    // An older nah wrote its files in OpenClaw's own install target,
    // without an install record. OpenClaw refuses a link while that target
    // exists. Refuse to remove a folder containing someone else's file.
    std::fs::create_dir_all(legacy_plugin.parent().unwrap()).unwrap();
    std::fs::rename(&plugin, &legacy_plugin).unwrap();
    assert!(status().contains("reinstall required"));
    std::fs::write(legacy_plugin.join("keep.txt"), "user").unwrap();
    let refused = run(&["hook", "openclaw", "install"]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("openclaw-plugin-not-owned"));
    assert_eq!(
        std::fs::read_to_string(legacy_plugin.join("keep.txt")).unwrap(),
        "user"
    );
    assert!(!plugin.exists());
    assert!(!record.exists());
    assert_eq!(calls_made(), "");
    std::fs::remove_file(legacy_plugin.join("keep.txt")).unwrap();
    let through_login_shell = nah_in_home(home, minimal_path, &["hook", "openclaw", "install"]);
    assert!(
        through_login_shell.status.success(),
        "{through_login_shell:?}"
    );
    assert_eq!(
        calls_made(),
        format!(
            "config get plugins --json\nplugins install --link {} --force --accept-capabilities\nplugins enable nah --accept-capabilities\n",
            plugin.display()
        )
    );
    assert!(!legacy_plugin.exists());
    assert_eq!(read_config()["plugins"]["load"]["paths"], json!([plugin]));
    let module = std::fs::read_to_string(plugin.join("index.js")).unwrap();
    assert!(module.starts_with("// Managed by nah."));
    assert!(module.contains(r#"["hook", "openclaw", "run", "--fail-closed"]"#));
    assert!(module.contains(env!("CARGO_BIN_EXE_nah")));
    assert!(status().contains("wiring current"));

    // Status reads OpenClaw's own report: no local install record, no
    // explicit enablement, or a running Gateway without the plugin is not
    // current, and neither is a report OpenClaw's CLI cannot give.
    std::fs::write(&gateway, r#"{"state":"unloaded"}"#).unwrap();
    assert!(status().contains("reinstall required"));
    std::fs::write(&gateway, r#"{"state":"active"}"#).unwrap();
    assert!(status().contains("wiring current"));
    std::fs::remove_file(&gateway).unwrap();
    let trust = state.join("stand-in-trust.json");
    std::fs::write(&trust, r#"{"reason":"install-path-mismatch"}"#).unwrap();
    assert!(status().contains("reinstall required"));
    std::fs::remove_file(&trust).unwrap();
    let recorded = std::fs::read(&record).unwrap();
    std::fs::remove_file(&record).unwrap();
    assert!(status().contains("reinstall required"));
    std::fs::write(&record, recorded).unwrap();
    let mut disabled = read_config();
    disabled["plugins"]["entries"]["nah"]["enabled"] = json!(false);
    std::fs::write(&config, disabled.to_string()).unwrap();
    assert!(status().contains("reinstall required"));
    let mut outside_allowlist = read_config();
    outside_allowlist["plugins"]["entries"]["nah"]["enabled"] = json!(true);
    outside_allowlist["plugins"]["allow"] = json!(["provider"]);
    std::fs::write(&config, outside_allowlist.to_string()).unwrap();
    assert!(status().contains("reinstall required"));
    std::fs::remove_file(home.join(".bash_profile")).unwrap();
    login_shell_path_in_home(home, minimal_path);
    let unanswered = nah_in_home(home, minimal_path, &["hook", "openclaw", "status"]);
    assert!(String::from_utf8_lossy(&unanswered.stdout).contains("reinstall required"));
    assert!(run(&["hook", "openclaw", "install"]).status.success());
    assert!(status().contains("wiring current"));

    // Uninstall restores the policy the user wrote before nah's first
    // install, which OpenClaw's own uninstall removes.
    let uninstalled = run(&["hook", "openclaw", "uninstall"]);
    assert!(uninstalled.status.success(), "{uninstalled:?}");
    assert!(!plugin.exists());
    assert!(!record.exists());
    // The allowlist edit made while installed stays; only nah's entry goes.
    assert_eq!(read_config()["plugins"]["allow"], json!(["provider"]));
    assert_eq!(read_config()["plugins"]["entries"].get("nah"), None);
    assert!(!home.join(".nah/openclaw-prior-plugin-policy.json").exists());
    let authored = json!({
        "gateway":{"port":18789},
        "plugins":{
            "allow":["provider","nah"],
            "deny":["other"],
            "load":{"paths":[home.join("provider-plugin")]},
            "entries":{"other":{"enabled":false},"nah":{"hooks":{"timeoutMs":5000}}}
        }
    });
    std::fs::write(&config, authored.to_string()).unwrap();
    assert!(run(&["hook", "openclaw", "install"]).status.success());
    assert!(status().contains("wiring current"));
    assert!(
        run(&["hook", "openclaw", "install", "--fail-closed"])
            .status
            .success()
    );
    assert!(run(&["hook", "openclaw", "uninstall"]).status.success());
    let restored = read_config();
    assert_eq!(restored["gateway"], authored["gateway"]);
    for setting in ["allow", "deny", "entries", "load"] {
        assert_eq!(
            restored["plugins"][setting], authored["plugins"][setting],
            "{setting}"
        );
    }
    std::fs::write(&config, json!({"plugins":{"deny":["nah"]}}).to_string()).unwrap();
    assert!(run(&["hook", "openclaw", "install"]).status.success());
    assert_eq!(read_config()["plugins"]["deny"], json!([]));
    assert!(run(&["hook", "openclaw", "uninstall"]).status.success());
    assert_eq!(read_config()["plugins"]["deny"], json!(["nah"]));
    assert_eq!(read_config()["plugins"]["entries"].get("nah"), None);

    // A plugin nah does not own stops uninstall before OpenClaw is asked.
    assert!(run(&["hook", "openclaw", "install"]).status.success());
    std::fs::write(plugin.join("keep.txt"), "user").unwrap();
    std::fs::remove_file(&calls).unwrap();
    let refused = run(&["hook", "openclaw", "uninstall"]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("openclaw-plugin-not-owned"));
    assert!(plugin.exists());
    assert_eq!(calls_made(), "");
    std::fs::remove_file(plugin.join("keep.txt")).unwrap();
    // A plugin an older nah wrote without telling OpenClaw is removed as files.
    std::fs::remove_file(home.join(".nah/openclaw-prior-plugin-policy.json")).unwrap();
    std::fs::remove_file(&record).unwrap();
    std::fs::rename(&plugin, &legacy_plugin).unwrap();
    assert!(run(&["hook", "openclaw", "uninstall"]).status.success());
    assert!(!legacy_plugin.exists());
    assert!(!plugin.exists());
    assert_eq!(calls_made(), "");
    assert!(run(&["hook", "openclaw", "uninstall"]).status.success());

    let outside = home.join("outside");
    std::fs::create_dir(&outside).unwrap();
    for path in [&plugin, &legacy_plugin] {
        symlink(&outside, path).unwrap();
        let symlinked = run(&["hook", "openclaw", "install"]);
        assert!(!symlinked.status.success());
        assert!(
            String::from_utf8_lossy(&symlinked.stderr)
                .contains("openclaw-plugin-symlink-unsupported")
        );
        assert!(path.is_symlink());
        std::fs::remove_file(path).unwrap();
    }

    let custom = Command::new(env!("CARGO_BIN_EXE_nah"))
        .args(["hook", "openclaw", "install"])
        .env("HOME", home)
        .env("OPENCLAW_STATE_DIR", home.join("other"))
        .output()
        .unwrap();
    assert!(!custom.status.success());
    assert!(String::from_utf8_lossy(&custom.stderr).contains("custom-openclaw-home-unsupported"));

    let legacy_home = tempfile::tempdir().unwrap();
    std::fs::create_dir(legacy_home.path().join(".clawdbot")).unwrap();
    let legacy = Command::new(env!("CARGO_BIN_EXE_nah"))
        .args(["hook", "openclaw", "install"])
        .env("HOME", legacy_home.path())
        .env_remove("OPENCLAW_HOME")
        .env_remove("OPENCLAW_STATE_DIR")
        .env_remove("OPENCLAW_CONFIG_PATH")
        .env_remove("OPENCLAW_PROFILE")
        .output()
        .unwrap();
    assert!(!legacy.status.success());
    assert!(String::from_utf8_lossy(&legacy.stderr).contains("legacy-openclaw-state-unsupported"));
}

#[cfg(unix)]
#[test]
fn failed_openclaw_migration_preserves_legacy_source_and_can_retry() {
    use std::os::unix::fs::PermissionsExt;

    if !support::interpreter_available("node") {
        return;
    }
    let home_temp = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(home_temp.path()).unwrap();
    let state = home.join(".openclaw");
    let plugin = state.join("nah-plugin");
    let legacy = state.join("extensions/nah");
    let backup = state.join("nah-plugin-legacy");
    let record = state.join("stand-in-install-record.json");
    let config = state.join("openclaw.json");
    let openclaw_path = support::openclaw_cli_path(&home);
    let run = |args: &[&str]| nah_in_home(&home, &openclaw_path, args);

    // Recreate the exact owned source and authored enablement of an
    // untracked, fail-closed legacy install.
    assert!(
        run(&["hook", "openclaw", "install", "--fail-closed"])
            .status
            .success()
    );
    let files = ["package.json", "openclaw.plugin.json", "index.js"];
    let original = files.map(|file| std::fs::read(plugin.join(file)).unwrap());
    std::fs::create_dir_all(legacy.parent().unwrap()).unwrap();
    std::fs::rename(&plugin, &legacy).unwrap();
    std::fs::remove_file(&record).unwrap();
    std::fs::remove_file(home.join(".nah/openclaw-prior-plugin-policy.json")).unwrap();
    let authored = json!({"plugins":{"entries":{"nah":{"enabled":true}}}});
    std::fs::write(&config, authored.to_string()).unwrap();
    let assert_legacy_restored = || {
        for (file, bytes) in files.iter().zip(&original) {
            assert_eq!(&std::fs::read(legacy.join(file)).unwrap(), bytes);
        }
        assert!(!backup.exists());
    };

    // A writable plugin in an unwritable extensions directory must not
    // become an empty, unrecognizable directory after a failed migration.
    // SAFETY: geteuid only reads the effective uid.
    if unsafe { libc::geteuid() } != 0 {
        let extensions = legacy.parent().unwrap();
        let permissions = std::fs::metadata(extensions).unwrap().permissions();
        std::fs::set_permissions(extensions, std::fs::Permissions::from_mode(0o555)).unwrap();
        let failed = run(&["hook", "openclaw", "install"]);
        std::fs::set_permissions(extensions, permissions).unwrap();
        assert!(!failed.status.success(), "{failed:?}");
        assert_legacy_restored();
        assert!(!record.exists());
    }

    // Restore the original source on either CLI error. The enable failure
    // occurs after the install record exists, so the new source stays too.
    for step in ["link", "enable"] {
        let refusal = state.join(format!("stand-in-refuse-{step}"));
        std::fs::write(&refusal, "").unwrap();
        // A failed attempt to change modes must not change the policy
        // that a flagless retry preserves from the restored legacy source.
        let failed = if step == "link" {
            run(&["hook", "openclaw", "install", "--fail-open"])
        } else {
            run(&["hook", "openclaw", "install"])
        };
        assert!(!failed.status.success(), "{failed:?}");
        assert!(
            String::from_utf8_lossy(&failed.stderr).contains(&format!("stand-in refused {step}"))
        );
        assert_legacy_restored();
        if step == "link" {
            assert!(!record.exists());
            assert_eq!(
                serde_json::from_slice::<Value>(&std::fs::read(&config).unwrap()).unwrap(),
                authored
            );
        } else {
            assert!(record.exists());
            assert!(plugin.join("index.js").exists());
        }
        std::fs::remove_file(refusal).unwrap();
    }

    // The backup is also recoverable if a process stopped after moving
    // the old source but before the CLI completed.
    std::fs::rename(&legacy, &backup).unwrap();
    let retried = run(&["hook", "openclaw", "install"]);
    assert!(retried.status.success(), "{retried:?}");
    assert!(!legacy.exists());
    assert!(!backup.exists());
    assert!(
        std::fs::read_to_string(plugin.join("index.js"))
            .unwrap()
            .contains(r#"["hook", "openclaw", "run", "--fail-closed"]"#)
    );
    let status = run(&["hook", "openclaw", "status"]);
    assert!(String::from_utf8_lossy(&status.stdout).contains("wiring current"));
    assert!(run(&["hook", "openclaw", "uninstall"]).status.success());
    let restored: Value = serde_json::from_slice(&std::fs::read(&config).unwrap()).unwrap();
    assert_eq!(
        restored["plugins"]["entries"],
        authored["plugins"]["entries"]
    );
}

#[cfg(unix)]
#[test]
fn generated_plugin_maps_openclaw_hook_results() {
    if !support::interpreter_available("node") {
        return;
    }
    let home_temp = tempfile::tempdir().unwrap();
    // macOS temp directories sit under a symlinked /var, and nah
    // resolves paths before matching them
    let home = std::fs::canonicalize(home_temp.path()).unwrap();
    let home = home.as_path();
    let project = repo(home);
    std::fs::write(project.join(".env"), "TOKEN=secret\n").unwrap();
    let openclaw_path = support::openclaw_cli_path(home);
    let install = |flag: Option<&str>| {
        let output = Command::new(env!("CARGO_BIN_EXE_nah"))
            .args(["hook", "openclaw", "install"])
            .args(flag)
            .env("HOME", home)
            .env("PATH", &openclaw_path)
            .env_remove("OPENCLAW_HOME")
            .env_remove("OPENCLAW_STATE_DIR")
            .env_remove("OPENCLAW_CONFIG_PATH")
            .env_remove("OPENCLAW_PROFILE")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    };
    install(None);

    let sdk = home.join(".openclaw/node_modules/openclaw");
    std::fs::create_dir_all(&sdk).unwrap();
    std::fs::write(
        sdk.join("package.json"),
        r#"{"name":"openclaw","type":"module","exports":{"./plugin-sdk/plugin-entry":"./plugin-entry.js"}}"#,
    )
    .unwrap();
    std::fs::write(
        sdk.join("plugin-entry.js"),
        "export function definePluginEntry(entry) { return entry; }\n",
    )
    .unwrap();
    let module = home.join(".openclaw/nah-plugin/index.js");
    const HARNESS: &str = r#"
import { pathToFileURL } from "node:url";
const plugin = await import(pathToFileURL(process.argv[1]));
let handler;
const api = {
  runtime: {
    agent: { resolveAgentWorkspaceDir() { return process.argv[2]; } },
    config: { current() { return {}; } },
  },
  on(name, callback) { if (name === "before_tool_call") handler = callback; },
};
plugin.default.register(api);
const result = await handler(
  { toolName: "read", params: { path: process.argv[3] } },
  { agentId: process.argv[4] === "missing" ? undefined : "main", sessionId: "session-1" },
);
process.stdout.write(JSON.stringify(result ?? null));
"#;
    // A call the plugin cannot get an answer for continues under fail-open,
    // as in 1.x, and blocks under fail-closed.
    for (path, mode, expected) in [
        ("src/lib.rs", "normal", "continue"),
        (".env", "normal", "block"),
        ("src/lib.rs", "missing", "unavailable"),
        ("src/lib.rs", "missing", "unavailable-fail-closed"),
    ] {
        if expected == "unavailable-fail-closed" {
            install(Some("--fail-closed"));
        }
        let output = crate::support::isolated_command("node")
            .args([
                "--input-type=module",
                "-e",
                HARNESS,
                module.to_str().unwrap(),
                project.to_str().unwrap(),
                path,
                mode,
            ])
            .env("HOME", home)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        if expected == "block" {
            assert_eq!(result["block"], true);
            assert!(
                result["blockReason"]
                    .as_str()
                    .unwrap()
                    .starts_with("nah · ")
            );
        } else if expected == "unavailable-fail-closed" {
            assert_eq!(
                result,
                json!({"block": true, "blockReason": "nah · evaluation was incomplete; this call was blocked"})
            );
        } else {
            assert!(result.is_null());
        }
    }
}
