//! Which validated tool input the bridge analyzes, and as what engine subject:
//! a shell command, visible source in a supported language, or a native tool
//! call whose typed fields the engine models.

use nah_proto::effects;
use nah_proto::tool::ToolCallInput;

use super::startup_code::StartupCode;
use super::{AdapterRefusal, RefusalKind, adapter_refusal};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceLanguage {
    Python,
    JavaScript,
    /// JavaScript run with Bun's globals (`Bun.file`, `Bun.write`), as
    /// OpenCode Code Mode runs its script.
    BunJavaScript,
    TypeScript,
    PowerShell,
    Pwsh,
    Cmd,
}

/// Validated runtime identity is retained independently of model support.
#[derive(Clone, Copy)]
pub enum SelectedInput<'a> {
    Shell(&'a ToolCallInput),
    /// A concrete process launch (`argv`) at `input`'s working directory, used
    /// when the runtime runs a command through an explicit shell invocation.
    Exec {
        input: &'a ToolCallInput,
        argv: &'a [String],
    },
    Source {
        input: &'a ToolCallInput,
        source: &'a str,
        language: SourceLanguage,
    },
    Native(&'a ToolCallInput),
    /// Code that `input` writes into a startup file or Git hook, analyzed as
    /// the later invocation that can run it.
    Startup {
        input: &'a ToolCallInput,
        code: &'a StartupCode,
    },
}
impl SelectedInput<'_> {
    pub fn input(&self) -> &ToolCallInput {
        match self {
            Self::Shell(input)
            | Self::Exec { input, .. }
            | Self::Native(input)
            | Self::Source { input, .. }
            | Self::Startup { input, .. } => input,
        }
    }
}

/// The command text the operator approves for a shell, PowerShell or cmd tool
/// call, as `plan_evidence` gave it to the engine; other subjects carry none.
pub(super) fn command_text(subject: &effinterp_proto::Subject) -> Option<&str> {
    match subject {
        effinterp_proto::Subject::Shell { source, .. } => Some(source),
        effinterp_proto::Subject::Source {
            source, language, ..
        } if matches!(language.as_str(), "powershell" | "cmd") => Some(source),
        effinterp_proto::Subject::Exec { argv, .. } => launched_shell_command(argv),
        _ => None,
    }
}

/// The command string carried by a shell-launch `Subject::Exec`, so hidden
/// character inspection still sees the command text when lowered to `Exec`.
fn launched_shell_command(argv: &[String]) -> Option<&str> {
    match argv {
        [prog, flag, cmd]
            if (prog.eq_ignore_ascii_case("pwsh.exe")
                || prog.eq_ignore_ascii_case("powershell.exe"))
                && flag.eq_ignore_ascii_case("-Command") =>
        {
            Some(cmd.as_str())
        }
        [prog, no_profile, flag, cmd]
            if (prog.eq_ignore_ascii_case("pwsh.exe")
                || prog.eq_ignore_ascii_case("powershell.exe"))
                && no_profile.eq_ignore_ascii_case("-NoProfile")
                && flag.eq_ignore_ascii_case("-Command") =>
        {
            Some(cmd.as_str())
        }
        [prog, flag, cmd]
            if prog.eq_ignore_ascii_case("cmd.exe") && flag.eq_ignore_ascii_case("/c") =>
        {
            Some(cmd.as_str())
        }
        [prog, flag, cmd]
            if matches!(prog.as_str(), "bash" | "sh" | "zsh")
                && matches!(flag.as_str(), "-lc" | "-c") =>
        {
            Some(cmd.as_str())
        }
        _ => None,
    }
}

/// The engine's typed tool call for a native tool's input, refusing fields the model does not know.
pub(super) fn native_tool_call(
    root: &ToolCallInput,
) -> Result<effinterp_proto::ToolCall, AdapterRefusal> {
    let unsupported = |code| adapter_refusal(root, RefusalKind::UnsupportedInput, code);
    let invalid = || adapter_refusal(root, RefusalKind::InvalidInput, "native-fields");
    let object = root.input().as_object().ok_or_else(invalid)?;
    let string = |key: &str| {
        object
            .get(key)
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .ok_or_else(invalid)
    };
    let allowed: Option<&[&str]> = match root.tool() {
        // `pages` (a PDF page range) and `allow_large` (lifting Claude Code's
        // size cap) never change which file is read.
        "Read" => Some(&["file_path", "offset", "limit", "pages", "allow_large"]),
        "Write" => Some(&["file_path", "content", "append"]),
        "FileRewrite" => Some(&["file_path", "added_text"]),
        "Delete" => Some(&["file_path"]),
        "Edit" => Some(&[
            "file_path",
            "old_string",
            "new_string",
            "replace_all",
            "edits",
        ]),
        "Glob" => Some(&["pattern", "path"]),
        "Grep" => Some(&[
            "pattern",
            "path",
            "glob",
            "type",
            "follow",
            "ignore_files",
            // Options that shape the output, not which files are searched.
            "output_mode",
            "-A",
            "-B",
            "-C",
            "context",
            "-n",
            "-i",
            "-o",
            "head_limit",
            "offset",
            "multiline",
        ]),
        "Find" => Some(&["pattern", "path", "limit"]),
        "apply_patch" => Some(&["command"]),
        "Ls" => Some(&["path"]),
        // Claude Code's `prompt` (what its model reads from the page) and
        // `offset` (where in the page text to resume) never change the
        // request. A runtime fetching several pages states them in `urls`.
        "WebFetch" => Some(&["url", "urls", "prompt", "offset"]),
        _ => None,
    };
    if allowed.is_some_and(|allowed| object.keys().any(|key| !allowed.contains(&key.as_str()))) {
        return Err(unsupported("native-options"));
    }
    Ok(match root.tool() {
        // A runtime's own tool that replaces a file whose resulting bytes the
        // call does not state, as Hermes's `cronjob_manage` rewrites its cron
        // store (`hermes_adapter.rs`).
        "FileRewrite" => effinterp_proto::ToolCall::FileWrite(effinterp_proto::FileWriteArgs {
            path: string("file_path")?,
            content: None,
            append: false,
        }),
        "Delete" => effinterp_proto::ToolCall::FileDelete(effinterp_proto::FileDeleteArgs {
            path: string("file_path")?,
        }),
        "process" | "OpenClawProcess" => return Err(unsupported("process-control")),
        "Read" => {
            let offset = object
                .get("offset")
                .map(|v| {
                    v.as_u64()
                        .and_then(|n| u32::try_from(n).ok())
                        .ok_or_else(invalid)
                })
                .transpose()?;
            let limit = object
                .get("limit")
                .map(|v| {
                    v.as_u64()
                        .and_then(|n| u32::try_from(n).ok())
                        .ok_or_else(invalid)
                })
                .transpose()?;
            let range = if offset.is_some() || limit.is_some() {
                let start_line = offset.unwrap_or(1);
                let end_line = limit
                    .map(|n| {
                        n.checked_sub(1)
                            .and_then(|n| start_line.checked_add(n))
                            .ok_or_else(invalid)
                    })
                    .transpose()?;
                Some(effinterp_proto::LineRange {
                    start_line,
                    end_line,
                })
            } else {
                None
            };
            effinterp_proto::ToolCall::FileRead(effinterp_proto::FileReadArgs {
                path: string("file_path")?,
                range,
            })
        }
        "Write" => effinterp_proto::ToolCall::FileWrite(effinterp_proto::FileWriteArgs {
            path: string("file_path")?,
            content: Some(string("content")?),
            append: match object.get("append") {
                None | Some(serde_json::Value::Bool(false)) => false,
                Some(serde_json::Value::Bool(true)) => true,
                _ => return Err(invalid()),
            },
        }),
        "Edit" => {
            if let Some(edits) = object.get("edits") {
                if object
                    .keys()
                    .any(|key| matches!(key.as_str(), "old_string" | "new_string" | "replace_all"))
                {
                    return Err(unsupported("native-batch-edit-mixed-fields"));
                }
                let edits = edits.as_array().ok_or_else(invalid)?;
                if edits.is_empty() {
                    return Err(invalid());
                }
                let edits = edits
                    .iter()
                    .map(|edit| {
                        let edit = edit.as_object().ok_or_else(invalid)?;
                        if edit.keys().any(|key| key != "oldText" && key != "newText") {
                            return Err(unsupported("native-batch-edit-entry-options"));
                        }
                        Ok(effinterp_proto::FileEditEntry {
                            old: edit
                                .get("oldText")
                                .and_then(|value| value.as_str())
                                .map(str::to_owned)
                                .ok_or_else(invalid)?,
                            new: edit
                                .get("newText")
                                .and_then(|value| value.as_str())
                                .map(str::to_owned)
                                .ok_or_else(invalid)?,
                            replace_all: false,
                        })
                    })
                    .collect::<Result<Vec<_>, AdapterRefusal>>()?;
                effinterp_proto::ToolCall::FileEditBatch(effinterp_proto::FileEditBatchArgs {
                    path: string("file_path")?,
                    match_original: root.edits_match_original(),
                    edits,
                })
            } else {
                let count = match object.get("replace_all") {
                    None | Some(serde_json::Value::Bool(false)) => Some(1),
                    Some(serde_json::Value::Bool(true)) => None,
                    _ => return Err(invalid()),
                };
                effinterp_proto::ToolCall::FileEdit(effinterp_proto::FileEditArgs {
                    path: string("file_path")?,
                    old: string("old_string")?,
                    new: string("new_string")?,
                    count,
                })
            }
        }
        "apply_patch" => effinterp_proto::ToolCall::FilePatch(effinterp_proto::FilePatchArgs {
            format: effinterp_proto::PatchFormat::ApplyPatch,
            text: string("command")?,
        }),
        "WebFetch" => {
            let urls = match (object.get("url"), object.get("urls")) {
                (Some(_), None) => vec![string("url")?],
                (None, Some(urls)) => urls
                    .as_array()
                    .ok_or_else(invalid)?
                    .iter()
                    .map(|url| url.as_str().map(str::to_owned).ok_or_else(invalid))
                    .collect::<Result<Vec<_>, _>>()?,
                _ => return Err(invalid()),
            };
            if urls.is_empty() || urls.iter().any(String::is_empty) {
                return Err(invalid());
            }
            effinterp_proto::ToolCall::NetFetch(effinterp_proto::NetFetchArgs { urls })
        }
        "Ls" => effinterp_proto::ToolCall::FsList(effinterp_proto::FsListArgs {
            path: string("path")?,
        }),
        "Glob" => effinterp_proto::ToolCall::FsGlob(effinterp_proto::FsGlobArgs {
            pattern: string("pattern")
                .and_then(|pattern| (!pattern.is_empty()).then_some(pattern).ok_or_else(invalid))?,
            root: object
                .get("path")
                .map(|value| {
                    value
                        .as_str()
                        .filter(|path| !path.is_empty())
                        .map(str::to_owned)
                        .ok_or_else(invalid)
                })
                .transpose()?,
        }),
        "Grep" => {
            let path = object
                .get("path")
                .map(|value| {
                    value
                        .as_str()
                        .filter(|path| !path.is_empty())
                        .map(str::to_owned)
                        .ok_or_else(invalid)
                })
                .transpose()?;
            let optional_string = |key: &str| {
                object
                    .get(key)
                    .map(|value| value.as_str().ok_or_else(invalid))
                    .transpose()
            };
            // Claude Code passes each whitespace-separated piece of `glob` as
            // its own `--glob`, splitting a piece without braces on commas.
            let globs = optional_string("glob")?
                .unwrap_or_default()
                .split_whitespace()
                .flat_map(|piece| {
                    let whole = piece.contains('{') && piece.contains('}');
                    piece.split(move |character| !whole && character == ',')
                })
                .filter(|glob| !glob.is_empty())
                .map(str::to_owned)
                .collect();
            let follow_links = match object.get("follow") {
                None => false,
                Some(serde_json::Value::Bool(follows)) => *follows,
                Some(_) => return Err(invalid()),
            };
            if !matches!(
                object.get("ignore_files"),
                None | Some(serde_json::Value::Bool(_))
            ) {
                return Err(invalid());
            }
            effinterp_proto::ToolCall::FsGrep(effinterp_proto::FsGrepArgs {
                pattern: string("pattern").and_then(|pattern| {
                    (!pattern.is_empty()).then_some(pattern).ok_or_else(invalid)
                })?,
                paths: path.map(|path| vec![path]),
                root: None,
                globs,
                types: optional_string("type")?
                    .filter(|name| !name.is_empty())
                    .map(|name| vec![name.to_owned()])
                    .unwrap_or_default(),
                follow_links,
            })
        }
        "Find" => effinterp_proto::ToolCall::FsFind(effinterp_proto::FsFindArgs {
            pattern: string("pattern")
                .and_then(|pattern| (!pattern.is_empty()).then_some(pattern).ok_or_else(invalid))?,
            root: string("path")
                .and_then(|path| (!path.is_empty()).then_some(path).ok_or_else(invalid))?,
            limit: object
                .get("limit")
                .map(|value| {
                    value
                        .as_u64()
                        .and_then(|value| u32::try_from(value).ok())
                        .ok_or_else(invalid)
                })
                .transpose()?,
        }),
        _ => effinterp_proto::ToolCall::Unknown(effinterp_proto::UnknownToolArgs {
            name: root.tool().to_owned(),
            args: root.input().clone(),
        }),
    })
}

/// Text a native call's request carries that its engine tool call drops,
/// which the credential scan still reads as the call's text: what Claude
/// Code's `WebFetch` asks its model about the page (`prompt`), and the text
/// a rewrite adds to its file (`added_text`, such as a notebook cell's
/// source).
pub(super) fn request_text_beyond_call(root: &ToolCallInput) -> Vec<&str> {
    let key = match root.tool() {
        "WebFetch" => "prompt",
        "FileRewrite" => "added_text",
        _ => return Vec::new(),
    };
    root.input()
        .get(key)
        .and_then(serde_json::Value::as_str)
        .into_iter()
        .collect()
}

/// The variable naming a ripgrep configuration file, whose options a search
/// tool that runs ripgrep takes on.
pub(super) const RIPGREP_CONFIGURATION_VARIABLE: &str = "RIPGREP_CONFIG_PATH";

/// Whether the native search `root` requests is one whose runtime runs it as
/// ripgrep without `--no-ignore`: its adapter says so with `ignore_files`.
/// The engine's search call has no field for it, so the bridge reads it here.
pub(super) fn native_search_reads_ignore_files(root: &ToolCallInput) -> bool {
    root.tool() == "Grep"
        && root.input().get("ignore_files") == Some(&serde_json::Value::Bool(true))
}

/// Native filesystem tools are explicit user requests. Search tools expose a
/// selected filesystem resource; they do not establish that file contents were
/// consumed by another program, so they remain filesystem access facts rather
/// than `ProgramInput` facts.
pub(super) fn native_access_purpose(subject: &effinterp_proto::Subject) -> effects::AccessPurpose {
    match subject {
        effinterp_proto::Subject::ToolCall {
            call:
                effinterp_proto::ToolCall::FileRead(_)
                | effinterp_proto::ToolCall::FileWrite(_)
                | effinterp_proto::ToolCall::FileEdit(_)
                | effinterp_proto::ToolCall::FileEditBatch(_)
                | effinterp_proto::ToolCall::FilePatch(_)
                | effinterp_proto::ToolCall::FsGlob(_)
                | effinterp_proto::ToolCall::FsGrep(_)
                | effinterp_proto::ToolCall::FsList(_),
            ..
        } => effects::AccessPurpose::Explicit,
        _ => effects::AccessPurpose::Unknown,
    }
}
