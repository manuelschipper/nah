//! The plugin policy for `nah` that OpenClaw's config held before nah's
//! install, so uninstall puts back what OpenClaw's own uninstall removes.
//!
//! `openclaw plugins install` adds `nah` to a non-empty `plugins.allow`,
//! drops it from `plugins.deny` and enables `plugins.entries.nah`;
//! `openclaw plugins uninstall` then removes `nah` from both lists and leaves
//! `plugins.entries.nah` as `{ "enabled": false }`. Neither knows which of
//! those settings the user wrote first. nah records them in
//! `~/.nah/openclaw-prior-plugin-policy.json` before its first install,
//! where self-protection covers them with the rest of `~/.nah`, and restores
//! them after OpenClaw's uninstall.

use std::ffi::OsStr;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::PLUGIN_ID;
use super::openclaw_cli::OpenClawCli;

/// The OpenClaw plugin settings for `nah` the user wrote before nah's
/// install: `nah` in the allowlist or denylist, and `plugins.entries.nah`.
#[derive(Debug, Deserialize, PartialEq, Serialize)]
pub(super) struct PriorPluginPolicy {
    allowed: bool,
    denied: bool,
    entry: Option<Value>,
}

impl PriorPluginPolicy {
    /// Reads the settings from OpenClaw's config through its CLI.
    fn read(cli: &OpenClawCli) -> Result<Self, String> {
        let plugins = cli.plugins_config()?;
        Ok(Self {
            allowed: names_nah(&plugins, "allow"),
            denied: names_nah(&plugins, "deny"),
            entry: plugins.pointer("/entries/nah").cloned(),
        })
    }

    /// Records the settings at `record` unless an earlier install already
    /// did, which keeps the settings from before nah's first install.
    pub(super) fn record_before_install(cli: &OpenClawCli, record: &Path) -> Result<(), String> {
        if record.exists() {
            return Ok(());
        }
        let prior = Self::read(cli)?;
        let bytes = serde_json::to_vec_pretty(&prior)
            .map_err(|_| "openclaw-prior-plugin-policy-write-failed")?;
        std::fs::write(record, bytes)
            .map_err(|_| "openclaw-prior-plugin-policy-write-failed".into())
    }

    /// The settings recorded at `record`; `None` when no install recorded
    /// them, as for a plugin an older nah wrote without telling OpenClaw.
    pub(super) fn recorded(record: &Path) -> Result<Option<Self>, String> {
        match std::fs::read(record) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|_| "openclaw-prior-plugin-policy-unreadable".into()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err("openclaw-prior-plugin-policy-unreadable".into()),
        }
    }

    /// Puts these settings back after `openclaw plugins uninstall`, through
    /// OpenClaw's config CLI.
    pub(super) fn restore(&self, cli: &OpenClawCli) -> Result<(), String> {
        let plugins = cli.plugins_config()?;
        for (list, listed) in [("allow", self.allowed), ("deny", self.denied)] {
            if listed && !names_nah(&plugins, list) {
                let mut ids = plugins
                    .get(list)
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                ids.push(Value::from(PLUGIN_ID));
                set_config(cli, &format!("plugins.{list}"), &Value::Array(ids))?;
            }
        }
        match &self.entry {
            Some(entry) => set_config(cli, "plugins.entries.nah", entry),
            None => cli.run(&["config", "unset", "plugins.entries.nah"].map(OsStr::new)),
        }
    }
}

fn set_config(cli: &OpenClawCli, path: &str, value: &Value) -> Result<(), String> {
    let value = value.to_string();
    cli.run(&[
        OsStr::new("config"),
        OsStr::new("set"),
        OsStr::new(path),
        OsStr::new(&value),
        OsStr::new("--strict-json"),
    ])
}

/// Whether `plugins.<list>` names `nah`; OpenClaw compares plugin ids trimmed
/// and in lowercase.
fn names_nah(plugins: &Value, list: &str) -> bool {
    plugins
        .get(list)
        .and_then(Value::as_array)
        .is_some_and(|ids| {
            ids.iter()
                .filter_map(Value::as_str)
                .any(|id| id.trim().eq_ignore_ascii_case(PLUGIN_ID))
        })
}
