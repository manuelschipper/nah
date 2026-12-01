//! Code a write hands to a later program start, and the subject used to judge it.

use std::sync::Arc;

use super::{AdapterRefusal, SourceLanguage, startup_sources};

/// Known code a write places in a startup file or Git hook for a later invocation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StartupCode {
    pub program: StartupProgram,
    /// The writer runs as a Git hook or as code written by one.
    pub(super) from_git_hook: bool,
    /// The writing request supplied these bytes, which the engine marks with
    /// `written_from_subject`. The mark follows a complete literal write
    /// through a copy in the same call. Only marked startup code enters the
    /// public selection, and its own writes must establish their authorship
    /// again.
    pub written_from_request: bool,
    /// Startup code the call writes is level 1; code that level-`n` code
    /// writes is level `n + 1`, counted against the engine's execution depth.
    pub level: u64,
    pub(super) source_writes: Option<Arc<startup_sources::StartupSourceWrites>>,
}

impl StartupCode {
    pub fn is_git_hook(&self) -> bool {
        matches!(self.program, StartupProgram::GitHook(_))
    }

    pub fn self_protection_only(&self) -> bool {
        self.from_git_hook || self.is_git_hook()
    }
}

/// Code a later program can run from a file the call writes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StartupProgram {
    Shell {
        source: String,
        shell: effinterp_proto::CommandShell,
        runs_before_prompt: bool,
    },
    GitHook(Box<effinterp_proto::Subject>),
    Source {
        language: SourceLanguage,
        source: String,
    },
}

/// Who writes startup code: the level its code gets and whether the writing
/// request supplied the writer's own bytes.
#[derive(Clone, Copy)]
pub(super) struct StartupWriter {
    pub(super) level: u64,
    pub(super) from_request: bool,
    pub(super) from_git_hook: bool,
    pub(super) max_level: u64,
}

/// What a write hands to a later program start from a startup file.
pub(super) enum WrittenStartup {
    Code(StartupCode),
    /// Nothing runs, as from an empty `.pth` or `*customize.py`.
    Inert,
    /// Bytes Nah cannot read now, or code past the execution depth.
    Unread,
}

impl StartupWriter {
    /// What `effect`, a write into `file`, hands to a later start.
    pub(super) fn written(
        &self,
        file: nah_proto::labels::host_integrity::StartupFile,
        effect: &effinterp_proto::Effect,
        copied: Option<&str>,
    ) -> WrittenStartup {
        use effinterp_proto::AttrValue;
        use nah_proto::labels::host_integrity::StartupFile;
        let shell_profile = matches!(file, StartupFile::ShellProfile { .. });
        let content = effect.attributes.get(
            if shell_profile && effect.attributes.contains_key("written_fragment") {
                "written_fragment"
            } else {
                "written_content"
            },
        );
        let text = match content {
            Some(AttrValue::String(content)) => Some((
                content.as_str(),
                effect.attributes.get("written_from_subject") == Some(&AttrValue::Bool(true)),
            )),
            _ if shell_profile => copied.map(|content| (content, false)),
            _ => None,
        };
        let Some((content, from_subject)) = text else {
            return WrittenStartup::Unread;
        };
        let source = file.executed_code(content);
        let program = match file {
            StartupFile::ShellProfile {
                shell,
                runs_before_prompt,
            } => StartupProgram::Shell {
                source,
                shell,
                runs_before_prompt,
            },
            StartupFile::PowerShellProfile => StartupProgram::Source {
                language: SourceLanguage::PowerShell,
                source,
            },
            StartupFile::PythonPathConfiguration | StartupFile::PythonCustomize => {
                if source.is_empty() {
                    return WrittenStartup::Inert;
                }
                StartupProgram::Source {
                    language: SourceLanguage::Python,
                    source,
                }
            }
        };
        if self.level > self.max_level {
            return WrittenStartup::Unread;
        }
        WrittenStartup::Code(StartupCode {
            program,
            from_git_hook: self.from_git_hook,
            written_from_request: self.from_request && from_subject,
            level: self.level,
            source_writes: None,
        })
    }
}

/// Profiles run from a directory unknown at write time. Git runs
/// worktree hooks from the repository root.
pub(super) fn startup_subject(
    code: &StartupCode,
    context: effinterp_proto::HostContext,
    source_subject: &impl Fn(
        &str,
        SourceLanguage,
        Option<String>,
        effinterp_proto::HostContext,
    ) -> Result<effinterp_proto::Subject, AdapterRefusal>,
) -> Result<effinterp_proto::Subject, AdapterRefusal> {
    match &code.program {
        StartupProgram::Shell { source, shell, .. } => Ok(effinterp_proto::Subject::Shell {
            source: source.clone(),
            cwd: None,
            context: effinterp_proto::HostContext {
                shell: *shell,
                ..context
            },
        }),
        StartupProgram::Source { source, language } => {
            source_subject(source, *language, None, context)
        }
        StartupProgram::GitHook(subject) => {
            let mut subject = *subject.clone();
            match &mut subject {
                effinterp_proto::Subject::Shell { context: host, .. }
                | effinterp_proto::Subject::Source { context: host, .. } => *host = context,
                _ => unreachable!("known hook content selects shell or source"),
            }
            Ok(subject)
        }
    }
}
