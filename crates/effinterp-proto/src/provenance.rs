use serde::{Deserialize, Serialize};

/// Provenance model for an executable selected by an ordered PATH search.
pub const PATH_SEARCH_MODEL: &str = "process/path-search@v0";

/// An observed executable that PATH can select if earlier entries do not win.
pub const PATH_CANDIDATE_MODEL: &str = "process/path-candidate@v0";

/// Homebrew prefix for GNU tar's stable plain-name PATH entry.
pub fn homebrew_gnu_tar_prefix(entry: &str) -> Option<&'static str> {
    match entry {
        "/opt/homebrew/opt/gnu-tar/libexec/gnubin/tar" => Some("/opt/homebrew"),
        "/usr/local/opt/gnu-tar/libexec/gnubin/tar" => Some("/usr/local"),
        _ => None,
    }
}

/// Index into a plan's `provenance` list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProvenanceRef(pub u32);

/// One evidence step. Nodes form a DAG: `antecedents` may only reference
/// earlier nodes in the plan's list, which forces topological order and
/// keeps serialization deterministic.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProvenanceNode {
    #[serde(flatten)]
    pub kind: ProvenanceKind,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub antecedents: Vec<ProvenanceRef>,
}

/// One command of an in-place sed program that edits numbered input lines.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SedLineEdit {
    /// The first and last addressed lines, from 1. None denotes the last line.
    pub first: Option<u64>,
    pub last: Option<u64>,
    /// The editing command.
    pub command: char,
    /// The substitution expression when the edit contains only that command.
    pub substitution: Option<SedSubstitution>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SedSubstitution {
    pub script: String,
    pub extended: bool,
    pub dialect: SedRegexDialect,
    /// Both character classification and collation use the C locale.
    pub c_locale: bool,
    /// The resolved spelling of the file opened by the `w` flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_to: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SedRegexDialect {
    Gnu,
    GnuPosix,
    Bsd,
    Portable,
}

/// Environment variables that select the locale of a text comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LocaleVariable {
    LcAll,
    LcCtype,
    LcCollate,
    Lang,
}

impl LocaleVariable {
    /// The spelling in the process environment.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LcAll => "LC_ALL",
            Self::LcCtype => "LC_CTYPE",
            Self::LcCollate => "LC_COLLATE",
            Self::Lang => "LANG",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProvenanceKind {
    /// A value supplied by the consumer as host context.
    HostContext { name: String },
    /// Admitted supporting input bytes; reading data does not imply executing it.
    SourceInput { path: String, digest: String },
    /// Byte span in the subject's source (shell subjects).
    SourceSpan { start: u32, end: u32 },
    /// An argv element of the subject (exec subjects).
    Argument { index: u32 },
    /// A named field in a native tool call's typed arguments.
    ToolArgument { name: String },
    /// A command or API model was applied. `model` is the model's stable id.
    ModelApplication { model: String },
    /// Analysis crossed into this node of the plan's execution graph.
    Execution { node: u32 },
    /// A case-insensitive comparison, case fold, or locale-dependent character match.
    CaseInsensitiveMatch {
        execution: u32,
        match_kind: String,
        locale: Option<String>,
        locale_variable: Option<String>,
        locale_established: bool,
        /// Host values needed to establish this fact, not effects of the command.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        locale_observation_variables: Vec<LocaleVariable>,
    },
    /// Request inherited POSIXLY_CORRECT to establish GNU sed's replacement
    /// case-conversion mode. This is observation metadata, not a command effect.
    SedPosixModeRequest { execution: u32 },
    /// Numbered edits every viable reading of this invocation agrees on.
    SedLineEdits {
        execution: u32,
        edits: Vec<SedLineEdit>,
    },
    /// A host answered one observation request. The outcome carries bounded
    /// metadata only: an identity, a kind, or a typed refusal, never bytes.
    /// Evidence about initial host state, not proof the operation happened.
    HostObservation {
        query: crate::ObservationQuery,
        outcome: crate::ObservationOutcome,
    },
}
