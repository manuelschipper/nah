use serde::{Deserialize, Serialize};

/// How an engine consumer can use a program.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgramRoleKind {
    Shell,
    Interpreter,
    Wrapper,
    Decoder,
    Locator,
    FolderPrinter,
    PackageManager,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgramCapability {
    ArchitectureSelection,
    AuditedScriptSelection,
    BackgroundLaunch,
    BourneSource,
    CaseFolded,
    InlineCommandString,
    CshStartup,
    EnvStartup,
    ScriptShebang,
    CommandPrefix,
    ScriptStdin,
    LegacyHookLauncher,
    NoSocketRedirection,
    PreservesIdentity,
    ScriptOperand,
    RetainsScriptSpelling,
    Shebang,
    SimpleCommandSource,
    SocketRedirection,
    UnmatchedPatternLiteral,
}

impl ProgramCapability {
    pub fn applies_to(self, role: ProgramRoleKind) -> bool {
        use ProgramRoleKind::{Interpreter, Shell, Wrapper};

        match self {
            Self::ArchitectureSelection | Self::BackgroundLaunch | Self::CommandPrefix => {
                role == Wrapper
            }
            Self::CaseFolded => matches!(role, Shell | Interpreter),
            Self::ScriptStdin => role == Interpreter,
            Self::PreservesIdentity => matches!(role, Shell | Wrapper),
            Self::Shebang => role == Wrapper,
            Self::InlineCommandString
            | Self::ScriptShebang
            | Self::LegacyHookLauncher
            | Self::ScriptOperand
            | Self::RetainsScriptSpelling => role == Interpreter,
            Self::AuditedScriptSelection
            | Self::BourneSource
            | Self::CshStartup
            | Self::EnvStartup
            | Self::NoSocketRedirection
            | Self::SimpleCommandSource
            | Self::SocketRedirection
            | Self::UnmatchedPatternLiteral => role == Shell,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgramMode {
    Age,
    Bun,
    Ccrypt,
    Decompress,
    Deno,
    Dirname,
    ExtractOrDecompress,
    FindOption,
    FirstNonOption,
    FirstOperand,
    Go,
    Gpg,
    Ipython,
    Java,
    Julia,
    Lua,
    Node,
    OptionalOperand,
    Perl,
    Php,
    Powershell,
    Python,
    Python2,
    R,
    Ruby,
    #[serde(rename = "rust-script")]
    RustScript,
    Typescript,
}

impl ProgramMode {
    pub fn role(self) -> ProgramRoleKind {
        match self {
            Self::Age
            | Self::Ccrypt
            | Self::Decompress
            | Self::ExtractOrDecompress
            | Self::FirstNonOption
            | Self::FirstOperand
            | Self::Gpg => ProgramRoleKind::Decoder,
            Self::Dirname | Self::OptionalOperand => ProgramRoleKind::FolderPrinter,
            Self::FindOption => ProgramRoleKind::Locator,
            Self::Bun
            | Self::Deno
            | Self::Go
            | Self::Ipython
            | Self::Java
            | Self::Julia
            | Self::Lua
            | Self::Node
            | Self::Perl
            | Self::Php
            | Self::Powershell
            | Self::Python
            | Self::Python2
            | Self::R
            | Self::Ruby
            | Self::RustScript
            | Self::Typescript => ProgramRoleKind::Interpreter,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProgramModel {
    #[serde(rename = "pkg/manager@v1")]
    PackageManager,
    #[serde(rename = "posix/shell@v0")]
    ShellInvocation,
}

impl ProgramModel {
    pub fn role(self) -> ProgramRoleKind {
        match self {
            Self::PackageManager => ProgramRoleKind::PackageManager,
            Self::ShellInvocation => ProgramRoleKind::Shell,
        }
    }
}

/// One documented role of one program. The role's reader interprets the
/// argument forms and chooses the applicable grammar or resolution strategy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgramRoleDeclaration {
    pub program: String,
    pub role: ProgramRoleKind,
    pub source: String,
    /// Why this invocation mode or capability counts for the role.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<ProgramMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_model: Option<ProgramModel>,
    /// Independent, named capabilities that role consumers can require.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<ProgramCapability>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arguments: Vec<Vec<String>>,
    /// Cache query forms a dedicated resolver can establish.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cache_arguments: Vec<Vec<String>>,
    /// Package registry ecosystem named by model effects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_ecosystem: Option<String>,
    /// The session treats this manager as able to run code from its project.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub runs_project_code: bool,
}

#[cfg(test)]
mod tests {
    use super::ProgramRoleDeclaration;
    use serde_json::json;

    #[test]
    fn misspelled_role_names_are_rejected_during_deserialization() {
        let mut row = json!({
            "program": "gpg",
            "role": "decoder",
            "mode": "gpg",
            "source": "gpg(1)"
        });
        assert!(serde_json::from_value::<ProgramRoleDeclaration>(row.clone()).is_ok());
        row["mode"] = json!("gpg_decrpyt");
        assert!(serde_json::from_value::<ProgramRoleDeclaration>(row).is_err());

        let mut row = json!({
            "program": "bash",
            "role": "shell",
            "capabilities": ["env_startup"],
            "source": "bash(1)"
        });
        assert!(serde_json::from_value::<ProgramRoleDeclaration>(row.clone()).is_ok());
        row["capabilities"] = json!(["env_starup"]);
        assert!(serde_json::from_value::<ProgramRoleDeclaration>(row).is_err());
    }
}
