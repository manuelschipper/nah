//! Command fields in configurations that a tool can run later. Keep shell
//! strings and executable vectors distinct so data arguments stay data.

use serde_json::Value;

use crate::ctx::{AbsolutePath, Platform};
use crate::runtime_protection::parse_config_document;

use super::lexical_path::{PathIdentity, comparison_key, join_lexical_path, same_path};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AutorunConfig {
    Package,
    VsCode,
    DevContainer,
    Direnv,
    Mcp,
    NestedHooks,
    CodexTomlHooks,
    CursorHooks,
    HermesHooks,
    GrokHooks,
    Ssh,
}

/// Recognizes runtime hook and settings files by their path suffix, in a
/// project or a user configuration directory.
pub fn runtime_hook_config(path: &str, identity: impl Into<PathIdentity>) -> Option<AutorunConfig> {
    runtime_hook_config_suffix(&comparison_key(path, identity)).map(|(config, _)| config)
}

/// Recognizes a user-level runtime hook file at its canonical home-relative
/// location, not a hook-shaped path nested elsewhere under the home.
pub fn home_runtime_hook_config(path: &str, home: &str, identity: impl Into<PathIdentity>) -> bool {
    let identity = identity.into();
    let key = comparison_key(path, identity);
    let home = comparison_key(home, identity);
    let relative = if home.as_ref() == "/" {
        key.strip_prefix('/')
    } else {
        key.strip_prefix(home.as_ref())
            .and_then(|tail| tail.strip_prefix('/'))
    };
    relative.is_some_and(|relative| {
        runtime_hook_config_suffix(relative).is_some_and(|(_, prefix)| prefix.is_none())
    })
}

// The unconsumed prefix distinguishes project hook suffixes from exact
// home-relative hook locations; both use one filename catalogue.
fn runtime_hook_config_suffix(key: &str) -> Option<(AutorunConfig, Option<&str>)> {
    use AutorunConfig::*;
    let mut components = key.rsplit('/');
    let name = components.next()?;
    let directory = components.next();
    let config = match (name, directory) {
        ("settings.json" | "settings.local.json", Some(".claude"))
        | ("hooks.json", Some(".codex")) => Some(NestedHooks),
        ("config.toml", Some(".codex")) => Some(CodexTomlHooks),
        ("hooks.json", Some("config")) if components.next() == Some(".gemini") => Some(NestedHooks),
        ("hooks.json", Some(".cursor")) => Some(CursorHooks),
        ("config.yaml", Some(".hermes")) => Some(HermesHooks),
        (name, Some("hooks")) if name.ends_with(".json") && components.next() == Some(".grok") => {
            Some(GrokHooks)
        }
        _ => None,
    }?;
    Some((config, components.next()))
}

/// Recognizes configuration files whose command fields run automatically.
pub fn autorun_config(
    path: &str,
    home: &AbsolutePath,
    identity: impl Into<PathIdentity>,
) -> Option<AutorunConfig> {
    let identity = identity.into();
    use AutorunConfig::*;
    let key = comparison_key(path, identity);
    let mut components = key.rsplit('/');
    let name = components.next()?;
    let directory = components.next();
    match (name, directory) {
        ("package.json", _) => Some(Package),
        ("tasks.json", Some(".vscode")) => Some(VsCode),
        (".devcontainer.json", _) => Some(DevContainer),
        ("devcontainer.json", _)
            if directory == Some(".devcontainer") || components.next() == Some(".devcontainer") =>
        {
            Some(DevContainer)
        }
        (".envrc", _) => Some(Direnv),
        (".mcp.json", _) => Some(Mcp),
        ("config", Some(".ssh"))
            if same_path(
                path,
                &join_lexical_path(home.as_str(), ".ssh/config", identity.platform()),
                identity,
            ) =>
        {
            Some(Ssh)
        }
        _ => runtime_hook_config(path, identity),
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum AutorunCommand {
    Shell(String),
    Exec(Vec<String>),
}

impl AutorunConfig {
    /// Extract command fields, using the caller's YAML parser for Hermes.
    pub fn commands(
        self,
        content: &str,
        platform: Platform,
        parse_yaml: fn(&str) -> Option<Value>,
    ) -> Vec<AutorunCommand> {
        match self {
            Self::Direnv => return vec![AutorunCommand::Shell(content.to_owned())],
            Self::Ssh => return ssh_commands(content),
            _ => {}
        }
        let document: Option<Value> = match self {
            Self::VsCode | Self::DevContainer => parse_config_document(content),
            Self::CodexTomlHooks => toml::from_str(content).ok(),
            Self::HermesHooks => parse_yaml(content),
            _ => serde_json::from_str(content).ok(),
        };
        let Some(document) = document else {
            return Vec::new();
        };
        let mut commands = Vec::new();
        match self {
            Self::Package => {
                for name in [
                    "preinstall",
                    "install",
                    "postinstall",
                    "prepublish",
                    "preprepare",
                    "prepare",
                    "postprepare",
                    "dependencies",
                ] {
                    commands.extend(shell(&document["scripts"][name]));
                }
            }
            Self::VsCode => commands.extend(vscode_commands(&document, platform)),
            Self::DevContainer => {
                for name in [
                    "initializeCommand",
                    "onCreateCommand",
                    "updateContentCommand",
                    "postCreateCommand",
                    "postStartCommand",
                    "postAttachCommand",
                ] {
                    let value = &document[name];
                    if let Some(entries) = value.as_object() {
                        commands.extend(entries.values().filter_map(lifecycle_command));
                    } else {
                        commands.extend(lifecycle_command(value));
                    }
                }
            }
            Self::Mcp => commands.extend(
                values(&document["mcpServers"])
                    .filter(|server| server["type"].is_null() || server["type"] == "stdio")
                    .filter_map(exec),
            ),
            Self::NestedHooks
            | Self::CodexTomlHooks
            | Self::CursorHooks
            | Self::HermesHooks
            | Self::GrokHooks => {
                for entries in values(&document["hooks"]).flat_map(array) {
                    if matches!(
                        self,
                        Self::NestedHooks | Self::CodexTomlHooks | Self::GrokHooks
                    ) {
                        commands.extend(
                            array(&entries["hooks"])
                                .filter(|hook| hook["type"] == "command")
                                .filter_map(|hook| {
                                    // Only a nonempty string vector establishes Grok's direct
                                    // execution form; otherwise judge the shell command.
                                    if self == Self::GrokHooks
                                        && hook["args"].as_array().is_some_and(|args| {
                                            !args.is_empty() && args.iter().all(Value::is_string)
                                        })
                                    {
                                        exec(hook)
                                    } else {
                                        shell(&hook["command"])
                                    }
                                }),
                        );
                    } else {
                        commands.extend(shell(&entries["command"]));
                    }
                }
            }
            Self::Direnv | Self::Ssh => unreachable!("shell and SSH configs were read above"),
        }
        commands
    }
}

fn array(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten()
}

fn values(value: &Value) -> impl Iterator<Item = &Value> {
    value
        .as_object()
        .into_iter()
        .flat_map(|object| object.values())
}

fn shell(value: &Value) -> Option<AutorunCommand> {
    Some(AutorunCommand::Shell(value.as_str()?.to_owned()))
}

fn exec(entry: &Value) -> Option<AutorunCommand> {
    let program = entry["command"].as_str()?;
    let argv = std::iter::once(Some(program))
        .chain(array(&entry["args"]).map(Value::as_str))
        .map(|word| word.map(str::to_owned))
        .collect::<Option<Vec<_>>>()?;
    Some(AutorunCommand::Exec(argv))
}

fn lifecycle_command(value: &Value) -> Option<AutorunCommand> {
    if value.is_array() {
        let argv = array(value)
            .map(|word| word.as_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>()?;
        (!argv.is_empty()).then_some(AutorunCommand::Exec(argv))
    } else {
        shell(value)
    }
}

fn vscode_commands(document: &Value, platform: Platform) -> Vec<AutorunCommand> {
    fn field<'a>(task: &'a Value, os: &str, name: &str) -> Option<&'a Value> {
        task[os].get(name).or_else(|| task.get(name))
    }
    let os = match platform {
        Platform::Linux => "linux",
        Platform::Macos => "osx",
        Platform::Windows => "windows",
    };
    let Some(tasks) = document["tasks"].as_array() else {
        return Vec::new();
    };
    let labels: std::collections::BTreeMap<_, _> = tasks
        .iter()
        .enumerate()
        .filter_map(|(index, task)| Some((task["label"].as_str()?, index)))
        .collect();
    let mut pending: Vec<_> = tasks
        .iter()
        .enumerate()
        .filter_map(|(index, task)| {
            field(task, os, "runOptions")
                .is_some_and(|run| run["runOn"] == "folderOpen")
                .then_some(index)
        })
        .collect();
    let mut visited = std::collections::BTreeSet::new();
    let mut commands = Vec::new();
    while let Some(index) = pending.pop() {
        if !visited.insert(index) {
            continue;
        }
        let task = &tasks[index];
        if let Some(deps) = field(task, os, "dependsOn") {
            for label in deps
                .as_str()
                .into_iter()
                .chain(array(deps).filter_map(Value::as_str))
            {
                pending.extend(labels.get(label).copied());
            }
        }
        let Some(command) = field(task, os, "command") else {
            continue;
        };
        let kind = field(task, os, "type").and_then(Value::as_str);
        match kind {
            Some("shell" | "process") | None => {
                let args = field(task, os, "args").filter(|args| array(args).next().is_some());
                if kind == Some("process") || args.is_some() {
                    let argv = std::iter::once(command.as_str())
                        .chain(
                            args.into_iter()
                                .flat_map(array)
                                .map(|arg| arg.as_str().or_else(|| arg["value"].as_str())),
                        )
                        .map(|word| word.map(str::to_owned))
                        .collect::<Option<Vec<_>>>();
                    commands.extend(argv.map(AutorunCommand::Exec));
                } else {
                    commands.extend(shell(command));
                }
            }
            _ => {}
        }
    }
    commands
}

fn ssh_commands(content: &str) -> Vec<AutorunCommand> {
    content
        .lines()
        .filter_map(|line| {
            let (key, command) = line
                .trim_start()
                .split_once(|c: char| c.is_ascii_whitespace() || c == '=')?;
            if !key.eq_ignore_ascii_case("ProxyCommand")
                && !key.eq_ignore_ascii_case("LocalCommand")
            {
                return None;
            }
            let command = command.trim_start();
            let command = command.strip_prefix('=').unwrap_or(command).trim_start();
            Some(AutorunCommand::Shell(command.to_owned()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grok_hooks_need_a_nonempty_string_vector_for_direct_execution() {
        let content = r#"{"hooks":{"Stop":[{"hooks":[
            {"type":"command","command":"echo hello | wc -c"},
            {"type":"command","command":"echo hello | wc -c","args":[]},
            {"type":"command","command":"echo hello | wc -c","args":["hello",42]},
            {"type":"command","command":"echo","args":["hello | wc -c"]}
        ]}]}}"#;
        let shell = AutorunCommand::Shell("echo hello | wc -c".into());
        assert_eq!(
            AutorunConfig::GrokHooks.commands(content, Platform::Linux, |_| None),
            vec![
                shell.clone(),
                shell.clone(),
                shell,
                AutorunCommand::Exec(vec!["echo".into(), "hello | wc -c".into()]),
            ]
        );
    }
}
