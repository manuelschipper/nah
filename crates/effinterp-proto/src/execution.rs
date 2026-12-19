use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{
    BoundaryRef, ByteSpan, ContainerStorage, ExecutionRealm, ProcessTable, ProvenanceRef,
    ResourceExpr, Subject,
};

/// Index into an execution graph's node table.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct ExecutionNodeRef(pub u32);

/// Confidence in the evidence selecting an execution target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionAssurance {
    Exact,
    /// The program word is not established, but every program it may name
    /// has the same name, the one its model was selected by: `"$d/rm"` with
    /// `d` unknown runs some file called `rm`. The model's requests hold for
    /// every program the launch may run, as they do for an exact launch of
    /// a path outside the system directories, so a name raises dangers.
    /// It never supports an excuse: `<?>/rm` can be any program named `rm`,
    /// so a check that relies on what the program is or leaves out requires
    /// `Exact`.
    Named,
    Alternatives,
    Heuristic,
    Widened,
}

impl ExecutionAssurance {
    /// Whether the launch establishes its program's name, exact or named, so
    /// its model's requests hold for every program it may run: a request
    /// proof crosses it and a danger check reads it. A check that relies on
    /// which program runs (an excuse, or an exact causal flow) still needs
    /// `Exact`.
    pub fn names_program(self) -> bool {
        matches!(self, Self::Exact | Self::Named)
    }
}

/// A stream endpoint inherited from another execution node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionStreamRef {
    pub node: ExecutionNodeRef,
    pub stream: ExecutionStream,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionStream {
    Stdin,
    Stdout,
    Stderr,
}

/// A value supplied directly to an execution's stdin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionStreamValue {
    pub value: ResourceExpr,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provenance: Vec<ProvenanceRef>,
}

/// Known stream connections for an execution. An absent endpoint is inherited
/// from the launcher without reinterpretation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionStreams {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdin: Option<ExecutionStreamRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdin_value: Option<ExecutionStreamValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout: Option<ExecutionStreamRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr: Option<ExecutionStreamRef>,
}

/// One analyzed launch or a typed unresolved continuation. A boundary node
/// keeps the intended subject and context so a failed transition remains
/// queryable instead of disappearing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionNode {
    pub subject: Subject,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boundary: Option<BoundaryRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub argv: Vec<ResourceExpr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwd: Option<ResourceExpr>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub environment: BTreeMap<String, Option<ResourceExpr>>,
    #[serde(default)]
    pub streams: ExecutionStreams,
    /// The launcher writes the source program's completion value to stdout.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub prints_completion: bool,
    /// What this execution writes to stdout includes the output of a shell
    /// function the analysis could not establish, such as a body that
    /// returns from a loop: it is as unknown as an unmodeled program's.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub function_output_unestablished: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mounts: Vec<ContainerStorage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_span: Option<ByteSpan>,
    pub realm: ExecutionRealm,
    /// Whose process table this execution's processes draw on. Absent
    /// (Host) in the common case so a host node serializes as before.
    #[serde(default, skip_serializing_if = "ProcessTable::is_host")]
    pub process_table: ProcessTable,
    pub assurance: ExecutionAssurance,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<ProvenanceRef>,
    /// Evidence for the file-backed execution input, when one was selected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input: Option<ExecutionInput>,
}

/// Why control moved between two execution nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionEdgeKind {
    Launch,
    Interpreter,
    Script,
    PackageScript,
    BuildTarget,
    ContainerRealm,
    CiRealm,
    DatabaseClient,
    ToolModel,
    Widening,
    Startup,
    Preload,
    Import,
    NativeLoader,
    BuildHook,
    PackageHook,
    VcsHook,
    Plugin,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionEdge {
    pub from: ExecutionNodeRef,
    pub to: ExecutionNodeRef,
    pub kind: ExecutionEdgeKind,
    /// Exact re-entry into an active node. Cycle edges are retained and are
    /// the only execution edges allowed to point to an earlier node.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cycle: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<ProvenanceRef>,
}

/// The causal execution graph for one plan. Node zero is always the analyzed
/// entry subject; every other node has at least one incoming edge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionGraph {
    pub entry: ExecutionNodeRef,
    pub nodes: Vec<ExecutionNode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edges: Vec<ExecutionEdge>,
    /// Literal and PID fragments of the entry shell's reported stdout.
    /// An initial unknown line from a known line-oriented producer is explicit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background_pid_output: Option<BackgroundPidOutput>,
    /// Background targets selected by waits in this execution graph.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub background_waits: Vec<BackgroundWait>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackgroundWait {
    pub execution: ExecutionNodeRef,
    pub source_span: ByteSpan,
    pub target: ResourceExpr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackgroundPidOutput {
    pub leading_line: bool,
    /// Separate stdout is required when stderr could join it in a tool result.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub requires_stdout: bool,
    pub parts: Vec<ResourceExpr>,
}

impl ExecutionGraph {
    /// A request proof cannot cross a widened or uncertain execution
    /// selection. A named selection is not uncertain about the model, only
    /// about which file carries the name, so a request proof crosses it.
    pub fn exact_request_selections(&self) -> Vec<bool> {
        exact_request_selections(self.nodes.iter().map(|node| node.assurance), &self.edges)
    }

    /// For each execution, whether it and every launch above it are exact,
    /// with no widening on the way: which program runs is established. An
    /// excuse check, one that relies on what a program does or leaves out,
    /// needs this; a named launch (`"$d/rm"`) may be any program of its name.
    pub fn identified_selections(&self) -> Vec<bool> {
        inherited_selections(
            self.nodes
                .iter()
                .map(|node| node.assurance == ExecutionAssurance::Exact),
            &self.edges,
        )
    }
}

pub(crate) fn exact_request_selections(
    assurances: impl Iterator<Item = ExecutionAssurance>,
    edges: &[ExecutionEdge],
) -> Vec<bool> {
    inherited_selections(assurances.map(ExecutionAssurance::names_program), edges)
}

/// Each node's own selection, false wherever a widening edge enters it, and
/// false below any node that is false.
fn inherited_selections(
    selections: impl Iterator<Item = bool>,
    edges: &[ExecutionEdge],
) -> Vec<bool> {
    let mut exact: Vec<_> = selections.collect();
    let mut children = vec![Vec::new(); exact.len()];
    for edge in edges {
        if let Some(children) = children.get_mut(edge.from.0 as usize) {
            children.push(edge.to.0 as usize);
        }
        if edge.kind == ExecutionEdgeKind::Widening
            && let Some(value) = exact.get_mut(edge.to.0 as usize)
        {
            *value = false;
        }
    }
    let mut pending: Vec<_> = exact
        .iter()
        .enumerate()
        .filter_map(|(i, value)| (!value).then_some(i))
        .collect();
    while let Some(parent) = pending.pop() {
        for &child in &children[parent] {
            if let Some(value) = exact.get_mut(child)
                && *value
            {
                *value = false;
                pending.push(child);
            }
        }
    }
    exact
}

/// Raw-byte content identity, shared with repository inputs. This is content-derived
/// evidence: it enables equality testing, but authenticates neither a file nor a runtime.
pub fn content_digest(bytes: &[u8]) -> String {
    format!("blake3:{}", blake3::hash(bytes).to_hex())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionInputRole {
    ExplicitInvocation,
    UnexpectedSelected,
    DependencyRequest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionPhase {
    Main,
    Startup,
    Preload,
    Import,
    NativeLoader,
    BuildHook,
    PackageHook,
    VcsHook,
    Plugin,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExecutionSelector {
    InvocationPath,
    Environment { variable: String },
    RuntimeOption { option: String },
    Dependency { specifier: String },
    SearchPath,
    Convention { name: String },
    DecodedFile { steps: Vec<String> },
}

/// Search candidates are ordered by runtime precedence, with the selected index
/// naming the winning candidate; direct selection records its literal request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExecutionSelection {
    Direct {
        request: String,
    },
    Search {
        candidates: Vec<ResourceExpr>,
        selected: Option<u32>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExecutionInputReason {
    Missing,
    Escapes,
    NotAFile,
    PermissionDenied,
    NamespaceDenied,
    Stale,
    Mismatched,
    Ambiguous,
    Oversize,
    BudgetRefused { limit: String },
    DependencyNotTraversed,
    ResolverUnavailable,
}

/// Observed bytes always have their raw digest, including unsupported encodings.
/// Predicted bytes were written earlier in the same invocation, so the input
/// does not depend on the host file as it exists before analysis.
/// Unobserved inputs cannot carry a digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExecutionContent {
    Observed {
        digest: String,
    },
    Predicted {
        digest: String,
        /// All bytes came from literal text in the invocation's subject.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        written_from_subject: bool,
    },
    Unobserved {
        reason: ExecutionInputReason,
    },
}

/// The requester is a prior execution node, distinct from the selected resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionInput {
    pub role: ExecutionInputRole,
    pub phase: ExecutionPhase,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected: Option<ResourceExpr>,
    pub assurance: ExecutionAssurance,
    pub selector: ExecutionSelector,
    pub requester: ExecutionNodeRef,
    pub requester_component: String,
    pub selection: ExecutionSelection,
    pub content: ExecutionContent,
}

impl ExecutionNode {
    /// Literal path of the selected execution input, for source-local attribution.
    pub fn selected_source_path(&self) -> Option<&str> {
        match self.input.as_ref()?.selected.as_ref()? {
            ResourceExpr::Literal { value } => Some(value),
            ResourceExpr::Concrete {
                identity: crate::ResourceIdentity::FsPath { path },
            } => Some(path),
            _ => None,
        }
    }
}
