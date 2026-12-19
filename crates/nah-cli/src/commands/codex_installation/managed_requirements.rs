//! Nah's managed Codex hooks: Nah's entries in `/etc/codex/requirements.toml`,
//! Codex's system requirements file, which `sudo nah hook codex install
//! --managed` edits through the shared core (`commands/managed_installation.rs`).
//!
//! Codex runs the hooks under `[hooks]` in `requirements.toml` as managed,
//! trusted by policy with no `/hooks` review. Pinning `[features] hooks =
//! true` there keeps a user's own `[features] hooks = false`, `--disable
//! hooks` or `-c features.hooks=false` from turning them off, and
//! `allow_managed_hooks_only = true` (`--exclusive`) makes Codex skip user,
//! project, session and plugin hooks.
//!
//! The file is the administrator's too, so Nah never re-renders it. It parses
//! the file with `toml_edit`, which keeps each key's and table's place in the
//! text, and edits by splicing bytes: Nah's hook groups and a `[features]`
//! table it creates are appended at the end, after one line ending; the pin
//! and `allow_managed_hooks_only` are one `key = value` line each, at the
//! start of a line. Inserted lines take the file's own line ending, and
//! uninstall removes exactly those bytes, so every byte of the
//! administrator's (tables, empty lists, comments, line endings, a missing
//! final newline) is left as it was. `managed.json` records each handler
//! Nah added, by event and command (`handler_record`), which keys, which
//! `[features]` table and whether the file itself Nah added
//! (`vendor_keys_set`), and only those are removed: an administrator's own
//! `nah hook codex run` entry is never Nah's. Every edit is checked
//! before it is written: the edited file must parse, and must equal the
//! original once Nah's additions are left out of both. Nah never rewrites a
//! file it cannot parse, and refuses a shape it cannot splice into (an
//! inline or dotted `hooks` or `[features]`, an inline hook list) and an
//! administrator's own `allow_managed_hooks_only = false` under
//! `--exclusive`, which it would otherwise have to overwrite.
//!
//! Unsupported: the system `/etc/codex/hooks.json` as a file Nah writes
//! (status warns when it runs Nah too), and the requirement sources that rank
//! above this file (cloud Agent Security requirements, a legacy
//! `managed_config.toml`, macOS MDM `requirements_toml_base64`), which Nah
//! cannot read and which can override the pin. Local Codex runs the call when
//! a hook crashes or times out, under either failure policy (observed in
//! Codex 0.172.0 by `tools/managed-harness` step 5; no vendor page says it).

use std::ops::Range;
use std::path::{Path, PathBuf};

use nah_proto::ctx::AbsolutePath;
use serde_json::{Value, json};
use toml_edit::{Item, Table};

use crate::live_state;
use crate::managed_mode::{ManagedMarker, ManagedRuntimeInstall, managed_install_directory};
use crate::runtime::{FailurePolicy, Runtime};
use crate::state_protection::check_owned_path;

use super::super::RuntimeHookStatus;
use super::super::hook_paths::{
    HookFileWriteErrorCodes, HookJsonReadErrorCodes, read_hook_json_object,
    write_managed_file_atomically,
};
use super::super::managed_installation::{
    AgentAccount, CheckedManagedInstall, ManagedFailure, ManagedHost, ManagedInstallRequest,
    ManagedReport, check_managed_install, commit_managed_install, create_root_directory,
    inspect_root_directory, named_account_user_install_lines, uninstall_managed,
};
use super::super::runtime::{ManagedRuntimeStatus, ManagedWiringStatus};
use super::{
    codex_command, inspect_codex_user_hooks, is_nah_codex_handler, nah_codex_executable_word,
};

/// Codex's system configuration directory on macOS and Linux.
const CODEX_MANAGED_DIRECTORY: &str = "/etc/codex";

const ALLOW_MANAGED_HOOKS_ONLY: &str = "allow_managed_hooks_only";

// What `managed.json`'s `vendor_keys_set` records Nah added to
// `requirements.toml`, so that uninstall removes only those.
/// The `hooks = true` line Nah put in the administrator's `[features]`.
const HOOKS_PIN_LINE: &str = "features.hooks";
/// The `[features]` table, holding the pin, that Nah appended.
const HOOKS_PIN_TABLE: &str = "features";
/// The `requirements.toml` file itself, which Nah created.
const REQUIREMENTS_FILE: &str = "requirements.toml";

/// What `vendor_keys_set` records for a hook handler Nah added:
/// `hooks.<event> <command>`.
fn handler_record(event: &str, command: &str) -> String {
    format!("hooks.{event} {command}")
}

/// Whether `handler`, under `event`, is one `added` records Nah added.
fn added_handler(added: &[String], event: &str, handler: &Value) -> bool {
    handler.get("type").and_then(Value::as_str) == Some("command")
        && handler
            .get("command")
            .and_then(Value::as_str)
            .is_some_and(|command| added.contains(&handler_record(event, command)))
}

const CODEX_REQUIREMENTS_WRITE_ERRORS: HookFileWriteErrorCodes = HookFileWriteErrorCodes {
    invalid_path: "invalid-codex-requirements-path",
    write_failed: "codex-requirements-write-failed",
    permissions: "codex-requirements-permissions-failed",
    sync_failed: "codex-requirements-sync-failed",
};

const CODEX_SYSTEM_HOOKS_READ_ERRORS: HookJsonReadErrorCodes = HookJsonReadErrorCodes {
    read_failed: "codex-system-hooks-read-failed",
    invalid: "invalid-codex-system-hooks",
};

/// What local Codex does when Nah's hook fails: observed in Codex 0.172.0
/// (`tools/managed-harness` step 5), which no vendor page documents.
const CODEX_HOOK_FAILURE: &str = "when nah's hook crashes or times out, Codex runs the call (observed in Codex 0.172.0), so --fail-closed covers only failures nah itself reports";

/// Installs Nah's managed Codex hooks on this machine.
pub(crate) fn install_codex_managed_hook(
    request: &ManagedInstallRequest,
) -> Result<ManagedReport, ManagedFailure> {
    install_codex_managed_hook_at(
        &ManagedHost::this_machine()?,
        &managed_install_directory(CODEX_MANAGED_DIRECTORY),
        request,
    )
}

/// Removes Nah's managed Codex hooks from this machine.
pub(crate) fn uninstall_codex_managed_hook() -> Result<ManagedReport, ManagedFailure> {
    uninstall_codex_managed_hook_at(
        &ManagedHost::this_machine()?,
        &managed_install_directory(CODEX_MANAGED_DIRECTORY),
    )
}

/// The managed wiring part of `nah hook codex status`, which needs no root:
/// Nah's entries in `requirements.toml`, the file's owner and mode, the
/// `[features] hooks` pin, whether `allow_managed_hooks_only` is in effect,
/// the failure policy and what Codex is assumed to do when the hook fails,
/// Nah's handler in the system `hooks.json`, and user-level installs in the
/// named agent accounts.
pub(crate) fn codex_managed_status(
    install: &ManagedRuntimeInstall,
    marker: &ManagedMarker,
) -> ManagedRuntimeStatus {
    match ManagedHost::this_machine() {
        Ok(host) => codex_managed_status_at(
            &host,
            &managed_install_directory(CODEX_MANAGED_DIRECTORY),
            install,
            marker,
        ),
        Err(error) => ManagedRuntimeStatus::new(
            ManagedWiringStatus::NotChecked(error.to_string()),
            install,
            marker,
            vec![error.to_string()],
        ),
    }
}

/// The system requirements file when it sets `allow_managed_hooks_only =
/// true`, so that Codex runs only managed hooks and skips every user-level
/// one, a user-wired Nah's included; `None` when it does not, or cannot be
/// read. Cloud and MDM requirements are not files Nah can read, so they are
/// not seen here.
pub(crate) fn codex_managed_hooks_only_source() -> Option<PathBuf> {
    codex_managed_hooks_only_source_at(&managed_install_directory(CODEX_MANAGED_DIRECTORY))
}

fn codex_managed_hooks_only_source_at(directory: &Path) -> Option<PathBuf> {
    let paths = CodexManagedPaths::new(directory);
    let requirements = read_codex_requirements(&paths.requirements).ok()??;
    requirements
        .managed_hooks_only()
        .then_some(paths.requirements)
}

struct CodexManagedPaths {
    directory: PathBuf,
    requirements: PathBuf,
    system_hooks: PathBuf,
}

impl CodexManagedPaths {
    fn new(directory: &Path) -> Self {
        Self {
            directory: directory.to_owned(),
            requirements: directory.join("requirements.toml"),
            system_hooks: directory.join("hooks.json"),
        }
    }
}

/// One of Nah's managed Codex handlers, under the matcher `*` in a hook
/// group of its own.
struct NahCodexHandler {
    event: &'static str,
    command: String,
    timeout: i64,
}

impl NahCodexHandler {
    /// The handler as the parsed requirements hold it.
    fn json(&self) -> Value {
        json!({"type": "command", "command": self.command, "timeout": self.timeout})
    }

    /// The hook group Nah appends, in the shape of the vendor's managed
    /// `[hooks]` example: `[[hooks.<event>]]` with the matcher, then
    /// `[[hooks.<event>.hooks]]` with the handler, each line ending in
    /// `newline`.
    fn group_text(&self, newline: &str) -> String {
        let event = self.event;
        let command = toml::Value::String(self.command.clone());
        [
            format!("[[hooks.{event}]]"),
            "matcher = \"*\"".to_owned(),
            String::new(),
            format!("[[hooks.{event}.hooks]]"),
            "type = \"command\"".to_owned(),
            format!("command = {command}"),
            format!("timeout = {}", self.timeout),
        ]
        .iter()
        .map(|line| format!("{line}{newline}"))
        .collect()
    }
}

/// Nah's managed handlers for `program`: the `PreToolUse` one that decides
/// and the `PostToolUse` one that settles session memory, each run as
/// `hook codex run --managed`.
fn managed_codex_handlers(
    program: &Path,
    policy: FailurePolicy,
) -> Result<[NahCodexHandler; 2], String> {
    Ok([
        NahCodexHandler {
            event: "PreToolUse",
            command: codex_command(program, &format!(" --managed{}", policy.command_suffix()))?,
            timeout: 5,
        },
        NahCodexHandler {
            event: "PostToolUse",
            command: codex_command(program, " --managed")?,
            timeout: 10,
        },
    ])
}

/// Codex's requirements file: its text, the parsed document that places each
/// key and table in that text, and the parsed value Nah reads.
struct CodexRequirements {
    text: String,
    document: toml_edit::Document<String>,
    parsed: Value,
}

/// Why the requirements file cannot be edited.
enum RequirementsError {
    Symlink,
    /// It cannot be read or does not parse as TOML; the detail says which.
    Invalid(String),
}

impl CodexRequirements {
    fn parse(text: String) -> Option<Self> {
        let parsed = toml::from_str(&text).ok()?;
        Some(Self {
            document: toml_edit::Document::parse(text.clone()).ok()?,
            text,
            parsed,
        })
    }

    /// The `[features]` table, which must be a table when present.
    fn features(&self) -> Result<Option<&serde_json::Map<String, Value>>, String> {
        match self.parsed.get("features") {
            None => Ok(None),
            Some(Value::Object(features)) => Ok(Some(features)),
            Some(_) => Err("[features] is not a table".to_owned()),
        }
    }

    /// Whether `[features] hooks = true` pins Codex's hooks on.
    fn hooks_pinned(&self) -> bool {
        self.parsed["features"]["hooks"] == Value::Bool(true)
    }

    /// Whether `[features]` turns hooks off, under its name or the
    /// deprecated `codex_hooks`.
    fn hooks_disabled(&self) -> bool {
        ["hooks", "codex_hooks"]
            .iter()
            .any(|key| self.parsed["features"][key] == Value::Bool(false))
    }

    fn managed_hooks_only(&self) -> bool {
        self.parsed[ALLOW_MANAGED_HOOKS_ONLY] == Value::Bool(true)
    }

    /// Whether the handlers `added` records are exactly `handlers`, each
    /// under the matcher `*`, and no other.
    fn nah_entries_current(&self, handlers: &[NahCodexHandler], added: &[String]) -> bool {
        let found = added_codex_entries(&self.parsed, added);
        found.len() == handlers.len()
            && handlers.iter().all(|handler| {
                let desired = handler.json();
                found.iter().any(|(event, matcher, found)| {
                    *event == handler.event && *matcher == Some("*") && **found == desired
                })
            })
    }

    /// The program the `PreToolUse` handler `added` records runs, unquoted.
    fn nah_program(&self, added: &[String]) -> Option<PathBuf> {
        let (_, _, handler) = added_codex_entries(&self.parsed, added)
            .into_iter()
            .find(|(event, _, _)| *event == "PreToolUse")?;
        let word = nah_codex_executable_word(handler["command"].as_str()?)?;
        let inner = word.strip_prefix('\'')?.strip_suffix('\'')?;
        Some(PathBuf::from(inner.replace("'\"'\"'", "'")))
    }

    /// The line ending inserted lines take: the file's CRLF when it uses
    /// one, LF otherwise.
    fn newline(&self) -> &'static str {
        if self.text.contains("\r\n") {
            "\r\n"
        } else {
            "\n"
        }
    }

    /// The `[features]` header's place in the text: `None` when there is no
    /// `[features]`. One written inline, with dotted keys, or only through
    /// `[features.<name>]` subtables has no header Nah can add the pin under.
    fn features_header(&self) -> Result<Option<Range<usize>>, String> {
        match self.document.get("features") {
            None => Ok(None),
            Some(Item::Table(features)) if !features.is_implicit() && !features.is_dotted() => {
                Ok(Some(span(features.span())))
            }
            Some(_) => Err(
                "[features] is written inline, with dotted keys or only through subtables, where nah cannot add its pin".to_owned(),
            ),
        }
    }

    /// Why `[[hooks.<event>]]` groups cannot be appended for `handlers`: a
    /// `hooks` written inline or with dotted keys, or an event whose list is
    /// written inline.
    fn hook_groups_unappendable(&self, handlers: &[NahCodexHandler]) -> Option<String> {
        let hooks = match self.document.get("hooks") {
            None => return None,
            Some(Item::Table(hooks)) if !hooks.is_dotted() => hooks,
            Some(_) => {
                return Some(
                    "hooks is written inline or with dotted keys, where nah cannot add [[hooks.<event>]] groups".to_owned(),
                );
            }
        };
        handlers
            .iter()
            .find(|handler| {
                hooks
                    .get(handler.event)
                    .is_some_and(|groups| !groups.is_array_of_tables())
            })
            .map(|handler| {
                format!(
                    "hooks.{} is not written as [[hooks.{}]] groups, so nah cannot add its own",
                    handler.event, handler.event
                )
            })
    }

    /// The removals of every handler `added` records: the whole hook group
    /// when it holds only those, otherwise each handler's table. Refuses one
    /// written inline, which Nah cannot remove line by line.
    fn nah_entry_removals(&self, added: &[String]) -> Result<Vec<Removal>, String> {
        let mut removals = Vec::new();
        let mut found = 0;
        if let Some(Item::Table(hooks)) = self.document.get("hooks") {
            for (event, groups) in hooks.iter() {
                let Some(groups) = groups.as_array_of_tables() else {
                    continue;
                };
                for group in groups.iter() {
                    let Some(handlers) = group.get("hooks").and_then(Item::as_array_of_tables)
                    else {
                        continue;
                    };
                    let owned = handlers
                        .iter()
                        .filter(|handler| is_added_handler_table(added, event, handler))
                        .collect::<Vec<_>>();
                    found += owned.len();
                    if owned.is_empty() {
                        continue;
                    }
                    if owned.len() == handlers.len() {
                        let end = handlers
                            .iter()
                            .map(table_end)
                            .chain([table_end(group)])
                            .max()
                            .expect("a group has its own end");
                        removals.push(Removal::Block(span(group.span()).start, end));
                    } else {
                        removals.extend(owned.into_iter().map(|handler| {
                            Removal::Block(span(handler.span()).start, table_end(handler))
                        }));
                    }
                }
            }
        }
        if found == added_codex_entries(&self.parsed, added).len() {
            Ok(removals)
        } else {
            Err("it holds a hook nah added written inline, which nah cannot remove".to_owned())
        }
    }

    /// The removal of the root `key = value` line of `key`.
    fn root_key_removal(&self, key: &str) -> Option<Removal> {
        let (key, value) = self.document.get_key_value(key)?;
        Some(Removal::Line(
            span(key.span()).start,
            span(value.span()).end,
        ))
    }

    /// The removal of what Nah added for the pin: its `hooks = true` line,
    /// and the whole `[features]` table when Nah appended it and nothing
    /// else has been added to it since.
    fn hooks_pin_removal(&self, table_added_by_nah: bool) -> Option<Removal> {
        let Some(Item::Table(features)) = self.document.get("features") else {
            return None;
        };
        let (key, value) = features.get_key_value("hooks")?;
        Some(if table_added_by_nah && features.len() == 1 {
            Removal::Block(span(features.span()).start, span(value.span()).end)
        } else {
            Removal::Line(span(key.span()).start, span(value.span()).end)
        })
    }
}

/// Whether a `[[hooks.<event>.hooks]]` table is a handler `added` records.
fn is_added_handler_table(added: &[String], event: &str, handler: &Table) -> bool {
    let field = |key| handler.get(key).and_then(Item::as_str);
    added_handler(
        added,
        event,
        &json!({"type": field("type"), "command": field("command")}),
    )
}

/// The place of a parsed key, value or table header in the text.
fn span(span: Option<Range<usize>>) -> Range<usize> {
    span.expect("a parsed document places every key, value and table")
}

/// Where the text of `table` ends: its header, or the last of its values,
/// counting values under dotted keys; tables with headers of their own are
/// not counted.
fn table_end(table: &Table) -> usize {
    table
        .iter()
        .filter_map(|(_, item)| match item {
            Item::Value(value) => Some(span(value.span()).end),
            Item::Table(dotted) if dotted.is_dotted() => Some(table_end(dotted)),
            _ => None,
        })
        .chain([span(table.span()).end])
        .max()
        .expect("a table has a header")
}

/// Bytes to take out of the text: the lines from the one holding the first
/// offset through the one holding the second.
#[derive(Clone, Copy)]
enum Removal {
    /// A `key = value` line Nah inserted at the start of a line, with its
    /// line ending, or, at the end of a file without a final line ending,
    /// with the line ending before it.
    Line(usize, usize),
    /// Lines Nah appended after one line ending, with that line ending
    /// (`append_block`): at the end of the file always, elsewhere when a
    /// blank line precedes them.
    Block(usize, usize),
}

impl Removal {
    fn start(self) -> usize {
        match self {
            Self::Line(start, _) | Self::Block(start, _) => start,
        }
    }
}

/// The text without `removals`, taken from the last to the first so that
/// each sees the text after it already as it ends.
fn remove_spans(text: &str, mut removals: Vec<Removal>) -> String {
    removals.sort_by_key(|removal| std::cmp::Reverse(removal.start()));
    let mut text = text.to_owned();
    for removal in removals {
        let (Removal::Line(start, end) | Removal::Block(start, end)) = removal;
        let from = text[..start].rfind('\n').map_or(0, |newline| newline + 1);
        let to = next_line_start(&text, end.min(text.len()));
        let before = &text[..from];
        let preceding = if before.ends_with("\r\n") {
            2
        } else {
            usize::from(before.ends_with('\n'))
        };
        let joined_to_preceding = match removal {
            Removal::Line(..) => to == text.len() && !text.ends_with('\n'),
            Removal::Block(..) => {
                to == text.len() || before[..before.len() - preceding].ends_with('\n')
            }
        };
        let from = if joined_to_preceding {
            from - preceding
        } else {
            from
        };
        text.replace_range(from..to, "");
    }
    text
}

/// Appends `block`, whose lines each end in a line ending, after one line
/// ending when the text is not empty.
fn append_block(text: &mut String, block: &str, newline: &str) {
    if !text.is_empty() {
        text.push_str(newline);
    }
    text.push_str(block);
}

/// Inserts the line `line` at `at`, the start of a line or the end of the
/// text: with its line ending after it, or before it at the end of a text
/// without a final line ending.
fn insert_line(text: &mut String, at: usize, line: &str, newline: &str) {
    if at == text.len() && !text.is_empty() && !text.ends_with('\n') {
        text.push_str(newline);
        text.push_str(line);
    } else {
        text.insert_str(at, &format!("{line}{newline}"));
    }
}

/// The start of the line after the one holding `at`, or the end of the text.
fn next_line_start(text: &str, at: usize) -> usize {
    text[at..]
        .find('\n')
        .map_or(text.len(), |newline| at + newline + 1)
}

/// `config` without what `added` records Nah added: its handlers, each hook
/// group, event list and `hooks` table left empty by their removal, the pin
/// and `allow_managed_hooks_only`, and an empty `[features]` or `hooks`
/// either way. An edit is sound when the file before and after it read the
/// same without Nah's additions.
fn without_nah_additions(mut config: Value, added: &[String]) -> Value {
    let handlers_added = added;
    let added = |key: &str| added.iter().any(|added| added == key);
    if let Some(root) = config.as_object_mut() {
        if let Some(events) = root.get_mut("hooks").and_then(Value::as_object_mut) {
            events.retain(|event, groups| {
                let Some(list) = groups.as_array_mut() else {
                    return true;
                };
                let before = list.len();
                list.retain_mut(|group| {
                    let Some(handlers) = group.get_mut("hooks").and_then(Value::as_array_mut)
                    else {
                        return true;
                    };
                    let count = handlers.len();
                    handlers.retain(|handler| !added_handler(handlers_added, event, handler));
                    handlers.len() == count || !handlers.is_empty()
                });
                list.len() == before || !list.is_empty()
            });
        }
        if (added(HOOKS_PIN_LINE) || added(HOOKS_PIN_TABLE))
            && let Some(features) = root.get_mut("features").and_then(Value::as_object_mut)
        {
            features.remove("hooks");
        }
        if added(ALLOW_MANAGED_HOOKS_ONLY) {
            root.remove(ALLOW_MANAGED_HOOKS_ONLY);
        }
        for table in ["hooks", "features"] {
            if root
                .get(table)
                .and_then(Value::as_object)
                .is_some_and(serde_json::Map::is_empty)
            {
                root.remove(table);
            }
        }
    }
    config
}

/// The edited text parsed, when it parses and reads as `original` does once
/// Nah's additions (`added`) are left out of both.
fn checked_edit(
    original: &CodexRequirements,
    text: String,
    added: &[String],
) -> Option<CodexRequirements> {
    let edited = CodexRequirements::parse(text)?;
    (without_nah_additions(edited.parsed.clone(), added)
        == without_nah_additions(original.parsed.clone(), added))
    .then_some(edited)
}

/// The handlers `added` records in `requirements.toml`, each with its event
/// and its group's matcher.
fn added_codex_entries<'a>(
    config: &'a Value,
    added: &[String],
) -> Vec<(&'a str, Option<&'a str>, &'a Value)> {
    codex_entries(config, |event, handler| {
        added_handler(added, event, handler)
    })
}

/// The handlers `owned` accepts in a Codex hook configuration
/// (`requirements.toml` or a `hooks.json`), each with its event and its
/// group's matcher.
fn codex_entries(
    config: &Value,
    owned: impl Fn(&str, &Value) -> bool,
) -> Vec<(&str, Option<&str>, &Value)> {
    let owned = &owned;
    let Some(events) = config.get("hooks").and_then(Value::as_object) else {
        return Vec::new();
    };
    events
        .iter()
        .filter_map(|(event, groups)| Some((event, groups.as_array()?)))
        .flat_map(|(event, groups)| {
            groups.iter().flat_map(move |group| {
                let matcher = group.get("matcher").and_then(Value::as_str);
                group
                    .get("hooks")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter(|handler| owned(event, handler))
                    .map(move |handler| (event.as_str(), matcher, handler))
            })
        })
        .collect()
}

/// The requirements file, `None` when it is absent. A link, anything but a
/// regular file, a file that cannot be read and one that does not parse are
/// errors.
fn read_codex_requirements(path: &Path) -> Result<Option<CodexRequirements>, RequirementsError> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(RequirementsError::Invalid(format!(
                "{} cannot be examined: {error}",
                path.display()
            )));
        }
        Ok(metadata) if metadata.is_symlink() => return Err(RequirementsError::Symlink),
        Ok(metadata) if !metadata.is_file() => {
            return Err(RequirementsError::Invalid(format!(
                "{} is not a regular file",
                path.display()
            )));
        }
        Ok(_) => {}
    }
    let text = std::fs::read_to_string(path).map_err(|error| {
        RequirementsError::Invalid(format!("{} cannot be read: {error}", path.display()))
    })?;
    CodexRequirements::parse(text).map(Some).ok_or_else(|| {
        RequirementsError::Invalid(format!("{} does not parse as TOML", path.display()))
    })
}

fn symlink_refusal(path: &Path) -> ManagedFailure {
    ManagedFailure::refused(
        "managed-vendor-file-symlink",
        format!(
            "{} is a link; nah edits only a regular file there and does not follow a link it did not make",
            path.display()
        ),
    )
}

fn invalid_refusal(detail: String) -> ManagedFailure {
    ManagedFailure::refused(
        "managed-vendor-file-invalid",
        format!("{detail}; nah never rewrites a file it cannot parse or edit in place"),
    )
}

/// A file whose edit does not read back as the original plus Nah's
/// additions: Nah writes nothing.
fn edit_mismatch(path: &Path) -> ManagedFailure {
    ManagedFailure::Failed(format!(
        "{}: editing it in place would change more than nah's own entries: codex-requirements-edit-mismatch",
        path.display()
    ))
}

/// The requirements file's text after an install, and what Nah added to it.
struct CodexInstallEdit {
    text: String,
    vendor_keys_set: Vec<String>,
}

/// Reads the requirements file and makes the Codex refusals (a link, a file
/// that does not parse or that Nah cannot edit in place, one whose
/// `[features]` turns hooks off, and an administrator's own
/// `allow_managed_hooks_only = false` under `--exclusive`), then edits it:
/// Nah's handlers replace any earlier ones when they are not current, the
/// pin is added where the file has none, and `allow_managed_hooks_only =
/// true` is added for an exclusive install or, when Nah added it before,
/// removed for one that is not. What Nah added at the last install and is
/// still there stays Nah's.
fn plan_codex_install(
    paths: &CodexManagedPaths,
    handlers: &[NahCodexHandler],
    checked: &CheckedManagedInstall,
) -> Result<CodexInstallEdit, ManagedFailure> {
    let path = &paths.requirements;
    let existing = match read_codex_requirements(path) {
        Ok(requirements) => requirements,
        Err(RequirementsError::Symlink) => return Err(symlink_refusal(path)),
        Err(RequirementsError::Invalid(detail)) => return Err(invalid_refusal(detail)),
    };
    let created = existing.is_none();
    let original = existing
        .unwrap_or_else(|| CodexRequirements::parse(String::new()).expect("an empty file parses"));
    let invalid = |detail: String| invalid_refusal(format!("{}: {detail}", path.display()));
    let pin = original
        .features()
        .map_err(invalid)?
        .and_then(|features| features.get("hooks"))
        .cloned();
    if original.hooks_disabled() {
        return Err(ManagedFailure::refused(
            "managed-vendor-hooks-disabled",
            format!(
                "{} sets [features] hooks = false, so Codex would run no hook, nah's included",
                path.display()
            ),
        ));
    }
    if pin.as_ref().is_some_and(|pin| !pin.is_boolean()) {
        return Err(invalid("[features] hooks is not true or false".to_owned()));
    }
    let added_before = |key: &str| {
        checked
            .recorded_vendor_keys_set
            .iter()
            .any(|added| added == key)
    };
    let exclusive_value = original.parsed.get(ALLOW_MANAGED_HOOKS_ONLY);
    if checked.exclusive && !added_before(ALLOW_MANAGED_HOOKS_ONLY) {
        match exclusive_value {
            None | Some(Value::Bool(true)) => {}
            Some(Value::Bool(false)) => {
                return Err(ManagedFailure::refused(
                    "managed-exclusive-conflict",
                    format!(
                        "{} sets allow_managed_hooks_only = false, and nah does not overwrite the administrator's own setting; change it there, or install without --exclusive",
                        path.display()
                    ),
                ));
            }
            Some(_) => {
                return Err(invalid(
                    "allow_managed_hooks_only is not true or false".to_owned(),
                ));
            }
        }
    }
    let recorded = &checked.recorded_vendor_keys_set;
    let entries_current = original.nah_entries_current(handlers, recorded);
    if !entries_current && let Some(detail) = original.hook_groups_unappendable(handlers) {
        return Err(invalid(detail));
    }
    // A handler Nah would add that the file already runs, and that Nah did
    // not add, is the administrator's: Nah would remove it at uninstall.
    let handler_records = handlers
        .iter()
        .map(|handler| handler_record(handler.event, &handler.command))
        .collect::<Vec<_>>();
    if let Some((event, _, handler)) = codex_entries(&original.parsed, |event, handler| {
        added_handler(&handler_records, event, handler) && !added_handler(recorded, event, handler)
    })
    .first()
    {
        return Err(ManagedFailure::refused(
            "managed-vendor-entry-conflict",
            format!(
                "{} already runs {} for {event}, an entry nah did not add and would not tell from its own; remove it, then install again",
                path.display(),
                handler["command"]
            ),
        ));
    }

    let mut vendor_keys_set = Vec::new();
    if created || added_before(REQUIREMENTS_FILE) {
        vendor_keys_set.push(REQUIREMENTS_FILE.to_owned());
    }
    // Removals first, each placed in the original text.
    let mut removals = Vec::new();
    if !entries_current {
        removals.extend(original.nah_entry_removals(recorded).map_err(invalid)?);
    }
    let exclusive_added_before =
        added_before(ALLOW_MANAGED_HOOKS_ONLY) && exclusive_value == Some(&Value::Bool(true));
    if exclusive_added_before && !checked.exclusive {
        removals.extend(original.root_key_removal(ALLOW_MANAGED_HOOKS_ONLY));
    }
    let removed = CodexRequirements::parse(remove_spans(&original.text, removals))
        .ok_or_else(|| edit_mismatch(path))?;
    let newline = original.newline();
    let mut text = removed.text.clone();
    // Then the insertions: the pin under the administrator's `[features]`
    // header, or a `[features]` table of Nah's, then Nah's hook groups at
    // the end, then `allow_managed_hooks_only` at the top.
    match pin {
        Some(_) => {
            for kept in [HOOKS_PIN_LINE, HOOKS_PIN_TABLE] {
                if added_before(kept) {
                    vendor_keys_set.push(kept.to_owned());
                }
            }
        }
        None => match removed.features_header().map_err(invalid)? {
            Some(header) => {
                insert_line(
                    &mut text,
                    next_line_start(&removed.text, header.end),
                    "hooks = true",
                    newline,
                );
                vendor_keys_set.push(HOOKS_PIN_LINE.to_owned());
            }
            None => {
                append_block(
                    &mut text,
                    &format!("[features]{newline}hooks = true{newline}"),
                    newline,
                );
                vendor_keys_set.push(HOOKS_PIN_TABLE.to_owned());
            }
        },
    }
    if !entries_current {
        for handler in handlers {
            append_block(&mut text, &handler.group_text(newline), newline);
        }
    }
    vendor_keys_set.extend(handler_records);
    if checked.exclusive {
        if exclusive_value.is_none() {
            insert_line(&mut text, 0, "allow_managed_hooks_only = true", newline);
            vendor_keys_set.push(ALLOW_MANAGED_HOOKS_ONLY.to_owned());
        } else if exclusive_added_before {
            vendor_keys_set.push(ALLOW_MANAGED_HOOKS_ONLY.to_owned());
        }
    }

    let mut added = vendor_keys_set.clone();
    added.extend(checked.recorded_vendor_keys_set.iter().cloned());
    let edited = checked_edit(&original, text, &added)
        .filter(|edited| {
            edited.nah_entries_current(handlers, &added)
                && edited.hooks_pinned()
                && (!checked.exclusive || edited.managed_hooks_only())
        })
        .ok_or_else(|| edit_mismatch(path))?;
    Ok(CodexInstallEdit {
        text: edited.text,
        vendor_keys_set,
    })
}

fn install_codex_managed_hook_at(
    host: &ManagedHost,
    directory: &Path,
    request: &ManagedInstallRequest,
) -> Result<ManagedReport, ManagedFailure> {
    let paths = CodexManagedPaths::new(directory);
    let checked = check_managed_install(host, Runtime::Codex, request, codex_user_install_present)?;
    inspect_root_directory(&paths.directory, host.owner)
        .map_err(|detail| ManagedFailure::refused("managed-vendor-directory-unsafe", detail))?;
    let handlers = managed_codex_handlers(&host.program, checked.failure_policy)
        .map_err(|code| ManagedFailure::Failed(format!("{}: {code}", host.program.display())))?;
    // Refuses before anything is written; the write plans again under
    // `install.lock`, from the file as it is then.
    plan_codex_install(&paths, &handlers, &checked)?;
    let committed = commit_managed_install(host, Runtime::Codex, &checked, || {
        create_root_directory(&paths.directory, host.owner)
            .map_err(|detail| ManagedFailure::refused("managed-vendor-directory-unsafe", detail))?;
        let edit = plan_codex_install(&paths, &handlers, &checked)?;
        write_managed_file_atomically(
            &paths.requirements,
            edit.text.as_bytes(),
            |written| written == edit.text.as_bytes(),
            &CODEX_REQUIREMENTS_WRITE_ERRORS,
        )
        .map_err(|code| {
            ManagedFailure::Failed(format!("{}: {code}", paths.requirements.display()))
        })?;
        Ok(edit.vendor_keys_set)
    })?;
    let policy = checked.failure_policy;
    let mut lines = vec![
        format!(
            "installed Codex managed hooks in {}",
            paths.requirements.display()
        ),
        format!(
            "exclusive: {}",
            if checked.exclusive { "on" } else { "off" }
        ),
        format!("failure policy: {}", policy.summary()),
        format!("note: {CODEX_HOOK_FAILURE}"),
    ];
    lines.extend(committed);
    lines.push(
        "next: restart open Codex sessions, then run `nah hook codex status` as an agent account to see the last managed decision".to_owned(),
    );
    lines.push(crate::commands::off_rules_install_line_at(
        &host
            .directory
            .join(crate::managed_mode::MANAGED_RULE_SWITCHES_FILE),
    ));
    Ok(ManagedReport {
        lines,
        warnings: checked.warnings,
    })
}

/// Whether `account` has Nah wired in its user-level Codex hooks, read under
/// its account-database home. Root reads a file the account controls, so
/// anything but a regular file or no file is refused before it is opened:
/// opening a FIFO would hang the install.
fn codex_user_install_present(account: &AgentAccount) -> Result<bool, String> {
    let hooks = account.home.join(".codex/hooks.json");
    match std::fs::symlink_metadata(&hooks) {
        Ok(metadata) if !metadata.is_file() && !metadata.is_symlink() => {
            return Err(format!("{} is not a regular file", hooks.display()));
        }
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(format!("{} cannot be examined", hooks.display()));
        }
        _ => {}
    }
    let home = account
        .home
        .to_str()
        .ok_or_else(|| "its home is not UTF-8".to_owned())?;
    let home =
        AbsolutePath::new(live_state::host_platform(), home).map_err(|error| error.to_string())?;
    inspect_codex_user_hooks(&home)
        .map(|inspection| inspection.status != RuntimeHookStatus::NotConfigured)
}

/// Removes Nah's handlers and what `managed.json` records Nah added: the
/// pin's line or its `[features]` table, `allow_managed_hooks_only`, and the
/// file itself when Nah created it and nothing else is left in it.
fn uninstall_codex_managed_hook_at(
    host: &ManagedHost,
    directory: &Path,
) -> Result<ManagedReport, ManagedFailure> {
    let paths = CodexManagedPaths::new(directory);
    uninstall_managed(host, Runtime::Codex, |recorded| {
        let path = &paths.requirements;
        let not_installed = || {
            vec![format!(
                "Codex managed hooks were not installed in {}",
                path.display()
            )]
        };
        let original = match read_codex_requirements(path) {
            Ok(None) => return Ok(not_installed()),
            Ok(Some(requirements)) => requirements,
            Err(RequirementsError::Symlink) => return Err(symlink_refusal(path)),
            Err(RequirementsError::Invalid(detail)) => return Err(invalid_refusal(detail)),
        };
        let added = recorded.map_or_else(Vec::new, |install| install.vendor_keys_set.clone());
        let added_by_nah = |key: &str| added.iter().any(|added| added == key);
        let mut removals = original
            .nah_entry_removals(&added)
            .map_err(|detail| invalid_refusal(format!("{}: {detail}", path.display())))?;
        if added_by_nah(HOOKS_PIN_LINE) || added_by_nah(HOOKS_PIN_TABLE) {
            removals.extend(original.hooks_pin_removal(added_by_nah(HOOKS_PIN_TABLE)));
        }
        if added_by_nah(ALLOW_MANAGED_HOOKS_ONLY) {
            removals.extend(original.root_key_removal(ALLOW_MANAGED_HOOKS_ONLY));
        }
        if removals.is_empty() {
            return Ok(not_installed());
        }
        let edited = checked_edit(&original, remove_spans(&original.text, removals), &added)
            .filter(|edited| added_codex_entries(&edited.parsed, &added).is_empty())
            .ok_or_else(|| edit_mismatch(path))?;
        if edited.text.is_empty() && added_by_nah(REQUIREMENTS_FILE) {
            std::fs::remove_file(path)
                .and_then(|()| crate::private_files::sync_parent_directory(&paths.directory))
                .map_err(|error| ManagedFailure::Failed(format!("{}: {error}", path.display())))?;
        } else {
            write_managed_file_atomically(
                path,
                edited.text.as_bytes(),
                |written| written == edited.text.as_bytes(),
                &CODEX_REQUIREMENTS_WRITE_ERRORS,
            )
            .map_err(|code| ManagedFailure::Failed(format!("{}: {code}", path.display())))?;
        }
        Ok(vec![format!(
            "uninstalled Codex managed hooks from {}",
            path.display()
        )])
    })
}

fn codex_managed_status_at(
    host: &ManagedHost,
    directory: &Path,
    install: &ManagedRuntimeInstall,
    marker: &ManagedMarker,
) -> ManagedRuntimeStatus {
    use std::os::unix::fs::MetadataExt;

    let paths = CodexManagedPaths::new(directory);
    let path = &paths.requirements;
    let reinstall = host.managed_reinstall_command(Runtime::Codex);
    let mut lines = Vec::new();
    let wiring = match read_codex_requirements(path) {
        Ok(None) => {
            lines.push(format!(
                "Codex managed wiring: missing from {}; reinstall: {reinstall}",
                path.display()
            ));
            ManagedWiringStatus::NeedsReinstall
        }
        Err(RequirementsError::Symlink) => {
            let detail = format!(
                "Codex managed wiring: not checked; {} is a link, which nah does not follow: managed-vendor-file-symlink",
                path.display()
            );
            lines.push(detail.clone());
            ManagedWiringStatus::NotChecked(detail)
        }
        Err(RequirementsError::Invalid(detail)) => {
            let detail =
                format!("Codex managed wiring: not checked; {detail}: managed-vendor-file-invalid");
            lines.push(detail.clone());
            ManagedWiringStatus::NotChecked(detail)
        }
        Ok(Some(requirements)) => {
            let added = &install.vendor_keys_set;
            let program = requirements.nah_program(added);
            let current = program
                .as_deref()
                .and_then(|program| managed_codex_handlers(program, install.failure_policy).ok())
                .is_some_and(|handlers| requirements.nah_entries_current(&handlers, added));
            let wiring = if current {
                lines.push(format!(
                    "Codex managed wiring: current in {}",
                    path.display()
                ));
                ManagedWiringStatus::Current
            } else {
                lines.push(format!(
                    "Codex managed wiring: reinstall required in {}; reinstall: {reinstall}",
                    path.display()
                ));
                ManagedWiringStatus::NeedsReinstall
            };
            if let Ok(metadata) = std::fs::symlink_metadata(path) {
                let owner = match metadata.uid() {
                    0 => "root".to_owned(),
                    uid => format!("uid {uid}"),
                };
                let mode = metadata.mode() & 0o7777;
                lines.push(format!("managed file: owner {owner}, mode {mode:04o}"));
                if metadata.uid() != host.owner || mode != 0o644 {
                    lines.push(
                        "warning: requirements.toml must be root-owned, mode 0644: Codex cannot read one its account cannot read, and an account that can write it can remove the hooks".to_owned(),
                    );
                }
            }
            if let Some(program) = program {
                lines.push(format!("managed program: {}", program.display()));
                if let Err(error) = check_owned_path(&program, host.owner) {
                    lines.push(format!(
                        "warning: the managed program fails the ownership check: {error}"
                    ));
                }
            }
            let set_by = |keys: &[&str]| {
                if install
                    .vendor_keys_set
                    .iter()
                    .any(|added| keys.contains(&added.as_str()))
                {
                    "nah"
                } else {
                    "the administrator"
                }
            };
            lines.push(if requirements.hooks_disabled() {
                format!(
                    "warning: {} sets [features] hooks = false, so Codex runs no hook, nah's included: managed-vendor-hooks-disabled",
                    path.display()
                )
            } else if requirements.hooks_pinned() {
                format!(
                    "managed hooks pin: [features] hooks = true, set by {}",
                    set_by(&[HOOKS_PIN_LINE, HOOKS_PIN_TABLE])
                )
            } else {
                "warning: managed hooks pin: none; a user's own [features] hooks = false turns nah's managed hooks off".to_owned()
            });
            lines.push(if requirements.managed_hooks_only() {
                format!(
                    "managed exclusive: on, set by {}: Codex skips user, project, session and plugin hooks",
                    set_by(&[ALLOW_MANAGED_HOOKS_ONLY])
                )
            } else if install.exclusive {
                "warning: managed exclusive: off, though nah was installed exclusive; user, project, session and plugin hooks still run".to_owned()
            } else {
                "managed exclusive: off".to_owned()
            });
            wiring
        }
    };
    lines.push(format!(
        "managed failure policy: {}; {CODEX_HOOK_FAILURE}",
        install.failure_policy.cli_name(),
    ));
    lines.extend(system_hooks_lines(&paths));
    lines.push(format!(
        "note: Codex's cloud requirements, a legacy managed_config.toml and macOS MDM requirements rank above {} and can override it; nah reads none of them",
        path.display()
    ));
    lines.extend(named_account_user_install_lines(
        host,
        marker,
        Runtime::Codex,
        codex_user_install_present,
    ));
    ManagedRuntimeStatus::new(wiring, install, marker, lines)
}

/// Whether the system `hooks.json`, which Codex loads beside
/// `requirements.toml` and Nah never writes, also runs Nah: Codex would then
/// run Nah twice per call.
fn system_hooks_lines(paths: &CodexManagedPaths) -> Vec<String> {
    let path = &paths.system_hooks;
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Ok(metadata) if metadata.is_file() => {}
        _ => {
            return vec![format!(
                "note: {} is not a regular file, so nah did not check it for its own hook",
                path.display()
            )];
        }
    }
    match read_hook_json_object(path, &CODEX_SYSTEM_HOOKS_READ_ERRORS) {
        Ok(hooks)
            if codex_entries(&hooks, |_, handler| is_nah_codex_handler(handler)).is_empty() =>
        {
            Vec::new()
        }
        Ok(_) => vec![format!(
            "warning: {} also runs nah's hook, so Codex runs nah twice per call; nah's managed hooks belong only in requirements.toml",
            path.display()
        )],
        Err(code) => vec![format!(
            "note: {} could not be checked for nah's hook: {code}",
            path.display()
        )],
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::commands::managed_installation::tests::{fixture_account, fixture_program};
    use crate::managed_mode::{MachineMode, detect_machine_mode};

    struct Fixture {
        _root: tempfile::TempDir,
        host: ManagedHost,
        codex: PathBuf,
        home: PathBuf,
    }

    /// A machine with an agent account `agent`, Nah's program, and no
    /// managed directory or `/etc/codex` yet.
    fn fixture() -> Fixture {
        let root = crate::managed_mode::test_fixture_directory();
        let program = fixture_program(root.path());
        let home = root.path().join("agent-home");
        std::fs::create_dir(&home).unwrap();
        let host = ManagedHost::fixture(
            &root.path().join("Nah"),
            &program,
            vec![fixture_account("agent", &home)],
        );
        Fixture {
            codex: root.path().join("codex"),
            home,
            host,
            _root: root,
        }
    }

    fn request(exclusive: bool, policy: Option<FailurePolicy>) -> ManagedInstallRequest {
        ManagedInstallRequest {
            users: vec!["agent".to_owned()],
            exclusive: Some(exclusive),
            failure_policy: policy,
        }
    }

    fn marker(fixture: &Fixture) -> ManagedMarker {
        match detect_machine_mode(&fixture.host.directory, fixture.host.owner) {
            MachineMode::Managed(install) => install.marker().clone(),
            mode => panic!("expected a managed machine, got {mode:?}"),
        }
    }

    /// What `managed.json` records Nah added, other than its hook handlers.
    fn recorded_keys(fixture: &Fixture) -> Vec<String> {
        let mut keys = marker(fixture)
            .runtime_install(Runtime::Codex)
            .unwrap()
            .vendor_keys_set
            .iter()
            .filter(|key| !key.starts_with("hooks."))
            .cloned()
            .collect::<Vec<_>>();
        keys.sort();
        keys
    }

    fn status(fixture: &Fixture) -> ManagedRuntimeStatus {
        let recorded = marker(fixture);
        codex_managed_status_at(
            &fixture.host,
            &fixture.codex,
            recorded.runtime_install(Runtime::Codex).unwrap(),
            &recorded,
        )
    }

    fn write_administrator_file(fixture: &Fixture, text: &str) -> PathBuf {
        std::fs::create_dir_all(&fixture.codex).unwrap();
        std::fs::set_permissions(&fixture.codex, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = fixture.codex.join("requirements.toml");
        std::fs::write(&path, text).unwrap();
        path
    }

    fn quote(program: &Path) -> String {
        crate::commands::quote_posix_shell_word(program.to_str().unwrap())
    }

    /// An administrator's requirements: comments, a root key, a `[features]`
    /// table without the pin, their own managed hook, and a table after it.
    const ADMINISTRATOR_REQUIREMENTS: &str = r#"# Fleet requirements, owned by IT.
allowed_approval_policies = ["on-request"]

[features]
# keep web search pinned off
web_search = false

[hooks]
managed_dir = "/enterprise/hooks"

[[hooks.PreToolUse]]
matcher = "^Bash$"

[[hooks.PreToolUse.hooks]]
type = "command"
command = "python3 /enterprise/hooks/pre_tool_use_policy.py"
timeout = 30

[mcp_servers.docs]
identity = { command = "docs-mcp" }   # trailing comment
"#;

    /// Install edits the administrator's file in place: Nah's two hook
    /// groups run the managed program as `--managed`, the pin joins the
    /// existing `[features]`, and `--exclusive` adds
    /// `allow_managed_hooks_only`; `managed.json` records the two. The
    /// administrator's text stays as it was around them. A reinstall changes
    /// nothing, one without `--exclusive` takes back only that line, and
    /// uninstall gives back the administrator's bytes.
    #[test]
    fn managed_install_edits_requirements_in_place_and_uninstall_restores_it() {
        let fixture = fixture();
        let host = &fixture.host;
        let path = write_administrator_file(&fixture, ADMINISTRATOR_REQUIREMENTS);
        install_codex_managed_hook_at(
            host,
            &fixture.codex,
            &request(true, Some(FailurePolicy::Block)),
        )
        .unwrap();
        let installed = std::fs::read_to_string(&path).unwrap();
        let metadata = std::fs::symlink_metadata(&path).unwrap();
        assert!(metadata.is_file());
        assert_eq!(metadata.permissions().mode() & 0o7777, 0o644);
        let program = quote(&host.program);
        let pre = format!(
            "[[hooks.PreToolUse]]\nmatcher = \"*\"\n\n[[hooks.PreToolUse.hooks]]\ntype = \"command\"\ncommand = \"{program} hook codex run --managed --fail-closed\"\ntimeout = 5\n"
        );
        let post = format!(
            "[[hooks.PostToolUse]]\nmatcher = \"*\"\n\n[[hooks.PostToolUse.hooks]]\ntype = \"command\"\ncommand = \"{program} hook codex run --managed\"\ntimeout = 10\n"
        );
        let expected = format!(
            "allow_managed_hooks_only = true\n{}\n{pre}\n{post}",
            ADMINISTRATOR_REQUIREMENTS.replace("[features]\n", "[features]\nhooks = true\n")
        );
        assert_eq!(installed, expected);
        let parsed: Value = toml::from_str(&installed).unwrap();
        assert_eq!(
            parsed["hooks"]["PreToolUse"][0]["matcher"],
            json!("^Bash$"),
            "the administrator's hook keeps its place"
        );
        let codex = marker(&fixture);
        let codex = codex.runtime_install(Runtime::Codex).unwrap();
        assert_eq!(
            (codex.exclusive, codex.failure_policy),
            (true, FailurePolicy::Block)
        );
        assert_eq!(
            recorded_keys(&fixture),
            [ALLOW_MANAGED_HOOKS_ONLY, HOOKS_PIN_LINE]
        );
        let program = quote(&host.program);
        for handler in [
            format!("hooks.PreToolUse {program} hook codex run --managed --fail-closed"),
            format!("hooks.PostToolUse {program} hook codex run --managed"),
        ] {
            assert!(codex.vendor_keys_set.contains(&handler), "{handler}");
        }
        let current = status(&fixture);
        assert_eq!(current.wiring, ManagedWiringStatus::Current);
        assert_eq!(current.failure_policy, FailurePolicy::Block);
        let lines = current.lines;
        assert!(
            lines[0].starts_with("Codex managed wiring: current"),
            "{lines:?}"
        );
        for expected in [
            "managed hooks pin: [features] hooks = true, set by nah",
            "managed exclusive: on, set by nah",
            CODEX_HOOK_FAILURE,
        ] {
            assert!(
                lines.iter().any(|line| line.contains(expected)),
                "{expected}: {lines:?}"
            );
        }
        assert_eq!(
            codex_managed_hooks_only_source_at(&fixture.codex),
            Some(path.clone())
        );

        // The same install again, and one that names neither --exclusive
        // nor --no-exclusive, leave the file as it is and keep both
        // additions Nah's; --no-exclusive takes back only that line.
        install_codex_managed_hook_at(host, &fixture.codex, &request(true, None)).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), installed);
        assert_eq!(recorded_keys(&fixture).len(), 2);
        let unstated = ManagedInstallRequest {
            exclusive: None,
            ..request(false, None)
        };
        install_codex_managed_hook_at(host, &fixture.codex, &unstated).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), installed);
        assert_eq!(recorded_keys(&fixture).len(), 2);
        install_codex_managed_hook_at(host, &fixture.codex, &request(false, None)).unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            installed.replacen("allow_managed_hooks_only = true\n", "", 1)
        );
        assert_eq!(recorded_keys(&fixture), [HOOKS_PIN_LINE]);

        // A handler edited by hand reads as stale.
        let edited = std::fs::read_to_string(&path)
            .unwrap()
            .replace("timeout = 5\n", "timeout = 6\n");
        std::fs::write(&path, edited).unwrap();
        let stale = status(&fixture);
        assert!(stale.lines[0].contains("reinstall required"));
        assert_eq!(stale.wiring, ManagedWiringStatus::NeedsReinstall);
        assert_eq!(stale.failure_policy, FailurePolicy::Block);

        let report = uninstall_codex_managed_hook_at(host, &fixture.codex).unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            ADMINISTRATOR_REQUIREMENTS
        );
        assert!(!marker(&fixture).manages(Runtime::Codex));
        assert!(
            report.lines[0].starts_with("uninstalled Codex managed hooks"),
            "{report:?}"
        );
    }

    /// Install and uninstall leave every byte of the administrator's as it
    /// was: empty lists and tables and their comments, CRLF line endings, and
    /// a file without a final line ending.
    #[test]
    fn install_then_uninstall_gives_back_the_administrators_bytes() {
        for administrator in [
            "# fleet\n[hooks]\nSessionStart = [] # intentionally no startup hooks\n",
            "[features] # reserved for later\n\n[hooks] # managed below\n",
            "# fleet\r\n[features]\r\ncomputer_use = false\r\n\r\n[hooks]\r\nmanaged_dir = \"/x\"\r\n",
            "computer_use_note = \"none\"",
            "[features]",
            "[[hooks.PreToolUse]]\nmatcher = \"^Bash$\"\n[[hooks.PreToolUse.hooks]]\ntype = \"command\"\ncommand = \"/x\"",
            // An administrator's own Nah entry is theirs, not one Nah added.
            "[[hooks.PreToolUse]]\nmatcher = \"*\"\n\n[[hooks.PreToolUse.hooks]]\ntype = \"command\"\ncommand = \"'/usr/local/bin/nah' hook codex run\"\ntimeout = 5\n",
        ] {
            let fixture = fixture();
            let path = write_administrator_file(&fixture, administrator);
            install_codex_managed_hook_at(&fixture.host, &fixture.codex, &request(true, None))
                .unwrap();
            let installed = std::fs::read_to_string(&path).unwrap();
            if administrator.contains("\r\n") {
                assert_eq!(
                    installed.matches('\n').count(),
                    installed.matches("\r\n").count(),
                    "every inserted line ends in CRLF: {installed:?}"
                );
            }
            uninstall_codex_managed_hook_at(&fixture.host, &fixture.codex).unwrap();
            assert_eq!(
                std::fs::read_to_string(&path).unwrap(),
                administrator,
                "{installed:?}"
            );
        }
    }

    /// With no `/etc/codex`, install creates it (0755) and a file holding
    /// only Nah's `[features]` table and hook groups, in the vendor example's
    /// order; uninstall removes the file it created. An administrator's own
    /// pin is not Nah's, so uninstall leaves it.
    #[test]
    fn a_requirements_file_nah_created_goes_and_an_administrators_pin_stays() {
        let fixture = fixture();
        let host = &fixture.host;
        install_codex_managed_hook_at(host, &fixture.codex, &request(false, None)).unwrap();
        let mode = std::fs::metadata(&fixture.codex)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o755);
        let path = fixture.codex.join("requirements.toml");
        let installed = std::fs::read_to_string(&path).unwrap();
        assert!(
            installed.starts_with("[features]\nhooks = true\n\n[[hooks.PreToolUse]]\n"),
            "{installed}"
        );
        assert_eq!(
            recorded_keys(&fixture),
            [HOOKS_PIN_TABLE, REQUIREMENTS_FILE]
        );
        uninstall_codex_managed_hook_at(host, &fixture.codex).unwrap();
        assert!(!path.exists());

        let administrator = "[features]\nhooks = true\n";
        std::fs::write(&path, administrator).unwrap();
        install_codex_managed_hook_at(host, &fixture.codex, &request(false, None)).unwrap();
        assert!(recorded_keys(&fixture).is_empty());
        assert!(
            status(&fixture)
                .lines
                .iter()
                .any(|line| line.ends_with("set by the administrator")),
        );
        uninstall_codex_managed_hook_at(host, &fixture.codex).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), administrator);

        // An administrator's empty file is theirs, and stays.
        std::fs::write(&path, "").unwrap();
        install_codex_managed_hook_at(host, &fixture.codex, &request(false, None)).unwrap();
        uninstall_codex_managed_hook_at(host, &fixture.codex).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
    }

    /// The Codex refusals: a link at the requirements file, a file that does
    /// not parse or that Nah cannot edit in place, one that turns hooks off
    /// (under either feature name), an administrator's own
    /// `allow_managed_hooks_only = false` under `--exclusive`, an entry Nah
    /// did not add that runs Nah's managed command, and a user-level install
    /// in a named account. Each leaves every file as it
    /// was, and the machine in user mode.
    #[test]
    fn codex_refusals_write_nothing() {
        let fixture = fixture();
        let host = &fixture.host;
        let refusal = |exclusive| {
            install_codex_managed_hook_at(host, &fixture.codex, &request(exclusive, None))
                .unwrap_err()
                .code()
                .unwrap()
        };
        let path = write_administrator_file(&fixture, "");
        std::fs::remove_file(&path).unwrap();
        let elsewhere = fixture.home.join("elsewhere.toml");
        std::fs::write(&elsewhere, "").unwrap();
        std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
        assert_eq!(refusal(false), "managed-vendor-file-symlink");
        std::fs::remove_file(&path).unwrap();

        for (text, exclusive, code) in [
            ("[features\n", false, "managed-vendor-file-invalid"),
            ("features = 1\n", false, "managed-vendor-file-invalid"),
            (
                "[features]\nhooks = \"yes\"\n",
                false,
                "managed-vendor-file-invalid",
            ),
            (
                "features = { computer_use = false }\n",
                false,
                "managed-vendor-file-invalid",
            ),
            (
                "[hooks]\nPreToolUse = []\n",
                false,
                "managed-vendor-file-invalid",
            ),
            (
                "[features]\nhooks = false\n",
                false,
                "managed-vendor-hooks-disabled",
            ),
            (
                "[features]\ncodex_hooks = false\n",
                false,
                "managed-vendor-hooks-disabled",
            ),
            (
                "# fleet baseline\nallow_managed_hooks_only = false   # keep user hooks\n",
                true,
                "managed-exclusive-conflict",
            ),
        ] {
            std::fs::write(&path, text).unwrap();
            assert_eq!(refusal(exclusive), code, "{text}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        }
        // An entry Nah did not add that runs exactly Nah's managed command:
        // uninstall could not tell it from Nah's own.
        let text = format!(
            "[[hooks.PostToolUse]]\nmatcher = \"*\"\n[[hooks.PostToolUse.hooks]]\ntype = \"command\"\ncommand = {}\n",
            toml::Value::String(format!("{} hook codex run --managed", quote(&host.program)))
        );
        std::fs::write(&path, &text).unwrap();
        assert_eq!(refusal(false), "managed-vendor-entry-conflict");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        std::fs::remove_file(&path).unwrap();

        std::fs::create_dir(fixture.home.join(".codex")).unwrap();
        std::fs::write(
            fixture.home.join(".codex/hooks.json"),
            serde_json::to_vec(
                &json!({"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{
                    "type": "command",
                    "command": "'/home/agent/.local/bin/nah' hook codex run",
                    "timeout": 5
                }]}]}}),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(refusal(false), "managed-user-install-present");
        assert!(!path.exists());
        assert!(!host.directory.exists());
    }

    /// Status names an administrator's `allow_managed_hooks_only` as the
    /// reason user wiring does not run, warns when the system `hooks.json`
    /// runs Nah too, and reports a file whose pin was removed.
    #[test]
    fn status_names_what_changes_whether_nah_runs() {
        let fixture = fixture();
        let host = &fixture.host;
        assert_eq!(codex_managed_hooks_only_source_at(&fixture.codex), None);
        let path = write_administrator_file(&fixture, "allow_managed_hooks_only = true\n");
        assert_eq!(
            codex_managed_hooks_only_source_at(&fixture.codex),
            Some(path.clone())
        );
        install_codex_managed_hook_at(host, &fixture.codex, &request(false, None)).unwrap();
        assert!(
            status(&fixture)
                .lines
                .iter()
                .any(|line| line.starts_with("managed exclusive: on, set by the administrator")),
        );
        let program = quote(&host.program);
        std::fs::write(
            fixture.codex.join("hooks.json"),
            serde_json::to_vec(&json!({"hooks": {"PreToolUse": [{"hooks": [{
                "type": "command",
                "command": format!("{program} hook codex run")
            }]}]}}))
            .unwrap(),
        )
        .unwrap();
        let text = std::fs::read_to_string(&path)
            .unwrap()
            .replace("hooks = true", "web_search = false");
        std::fs::write(&path, text).unwrap();
        let lines = status(&fixture).lines;
        for expected in ["runs nah twice per call", "managed hooks pin: none"] {
            assert!(
                lines.iter().any(|line| line.contains(expected)),
                "{expected}: {lines:?}"
            );
        }
        std::fs::write(&path, "[").unwrap();
        assert!(matches!(
            status(&fixture).wiring,
            ManagedWiringStatus::NotChecked(_)
        ));
        std::fs::remove_file(&path).unwrap();
        assert_eq!(status(&fixture).wiring, ManagedWiringStatus::NeedsReinstall);
    }
}
