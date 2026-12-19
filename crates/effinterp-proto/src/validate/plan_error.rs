use std::fmt;

use super::subject::SubjectValidationError;
use crate::SCHEMA_V2;

/// A semantic invariant violated by a parsed plan. Table indices are zero-based.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationError {
    InvalidCondition {
        context: String,
    },
    InvalidRequestAssurance {
        effect: usize,
    },
    InvalidEffectId {
        effect: usize,
    },
    DuplicateEffectId {
        effect: usize,
    },
    WrongSchema {
        found: String,
    },
    EmptyAnalysisField {
        field: &'static str,
    },
    InvalidCommandWalkCut,
    InvalidSubject {
        error: SubjectValidationError,
    },
    MalformedOperation {
        effect: usize,
        operation: String,
    },
    NestedAttributeList {
        effect: usize,
        attribute: String,
    },
    UncoveredDomain {
        effect: usize,
        domain: String,
    },
    DanglingProvenanceRef {
        context: String,
        index: u32,
    },
    InvalidSourceInputProvenance {
        node: usize,
    },
    InvalidHostObservationProvenance {
        node: usize,
    },
    ForwardAntecedent {
        node: usize,
        antecedent: u32,
    },
    DanglingExecutionRef {
        context: String,
        node: u32,
    },
    ConflictingStdinSources {
        node: usize,
    },
    DanglingBoundaryRef {
        node: usize,
        boundary: u32,
    },
    InvalidExecutionInput {
        node: usize,
    },
    MissingExecutionEntry,
    ExecutionEdgeOrder {
        edge: usize,
    },
    ExecutionNodeWithoutIncoming {
        node: usize,
    },
    EffectRealmMismatch {
        effect: usize,
    },
    EmptyResourceParts {
        effect: usize,
    },
    InvalidPattern {
        effect: usize,
    },
    EmptyPattern {
        effect: usize,
    },
    EmptyBoundaryDomains {
        boundary: usize,
    },
    MalformedBoundaryReason {
        boundary: usize,
        reason: String,
    },
    InvalidBoundaryDomain {
        boundary: usize,
        domain: String,
    },
    UnexplainedCoverage {
        domain: String,
    },
    UnexplainedCausalityCoverage,
    InvalidCoverageGaps {
        domain: String,
    },
    UnclaimedBoundaryDomain {
        boundary: usize,
        domain: String,
    },
    /// A boundary declares opacity in a domain the coverage map still reports
    /// as Full — a plan cannot be both opaque and complete there.
    BoundaryContradictsCoverage {
        boundary: usize,
        domain: String,
    },
    BoundaryResourceDomainMismatch {
        boundary: usize,
        domain: Option<String>,
    },
    InvalidBoundaryResource {
        boundary: usize,
    },
    NonCanonicalBoundaryResource {
        boundary: usize,
    },
    InvalidBoundaryLimit {
        boundary: usize,
        limit: Option<String>,
    },
    /// Environment scope on a reason that does not name environment behavior,
    /// or on a boundary that is a limit or a parse or support failure.
    InvalidEnvironmentScope {
        boundary: usize,
    },
    /// A concrete resource identity carries an empty required field or an
    /// otherwise invalid identity field: an invalid resource scope, a
    /// managed-infrastructure tool other than `terraform`/`tofu`, only one of
    /// `resource_type` and `address`, or a forbidden artifact field shape.
    EmptyResourceIdentity {
        effect: usize,
    },
    NonCanonicalResource {
        effect: usize,
    },
    /// A concrete effect targets a resource identity of an incompatible
    /// family (e.g. filesystem.* on a database table).
    IncompatibleResourceFamily {
        effect: usize,
        operation: String,
        identity: &'static str,
    },
    DuplicateOccurrenceId {
        node: usize,
        id: String,
    },
    CausalRealmMismatch {
        node: usize,
    },
    CausalDanglingOccurrence {
        edge: usize,
        id: String,
    },
    /// A `resource_transfer` edge whose endpoint is not a resource
    /// interaction: a transfer relates the two endpoints of one modeled
    /// movement, so a port, value, or boundary endpoint is corrupt.
    CausalTransferEndpoint {
        edge: usize,
    },
    InvalidCausalCardinality {
        context: String,
    },
    CausalOrder {
        context: String,
    },
    /// A resource interaction names an effect index past the plan's effects.
    CausalInteractionEffectDangling {
        node: usize,
        effect: u32,
    },
    /// A resource interaction names an effect an earlier interaction names.
    CausalInteractionEffectDuplicate {
        node: usize,
        effect: u32,
    },
    /// A resource interaction's copied fields differ from its named effect's.
    CausalInteractionEffectMismatch {
        node: usize,
        effect: u32,
    },
    /// An effect has no resource interaction in a graph that declares no
    /// node-limit loss.
    CausalInteractionMissing {
        effect: usize,
    },
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCondition { context } => write!(f, "invalid condition at {context}"),
            Self::InvalidRequestAssurance { effect } => write!(
                f,
                "effects[{effect}] has unsupported exact request assurance"
            ),
            Self::InvalidEffectId { effect } => {
                write!(f, "effects[{effect}] has an invalid or mismatched ID")
            }
            Self::DuplicateEffectId { effect } => write!(f, "effects[{effect}] has a duplicate ID"),
            Self::WrongSchema { found } => {
                write!(f, "schema is {found:?}, expected {SCHEMA_V2:?}")
            }
            Self::EmptyAnalysisField { field } => write!(f, "analysis.{field} is empty"),
            Self::InvalidCommandWalkCut => {
                write!(f, "analysis.command_walk_cuts contains a non-source span")
            }
            Self::InvalidSubject { error } => write!(f, "subject is invalid: {error}"),
            Self::MalformedOperation { effect, operation } => {
                write!(f, "effects[{effect}] operation {operation:?} is malformed")
            }
            Self::NestedAttributeList { effect, attribute } => write!(
                f,
                "effects[{effect}] attribute {attribute:?} nests a list in a list"
            ),
            Self::UncoveredDomain { effect, domain } => write!(
                f,
                "effects[{effect}] domain {domain:?} has no coverage entry"
            ),
            Self::InvalidSourceInputProvenance { node } => {
                write!(f, "invalid supporting source provenance at node {node}")
            }
            Self::InvalidHostObservationProvenance { node } => {
                write!(f, "invalid host observation provenance at node {node}")
            }
            Self::DanglingProvenanceRef { context, index } => {
                write!(f, "{context} references missing provenance node {index}")
            }
            Self::ForwardAntecedent { node, antecedent } => write!(
                f,
                "provenance[{node}] antecedent {antecedent} is not an earlier node"
            ),
            Self::DanglingExecutionRef { context, node } => {
                write!(f, "{context} references missing execution node {node}")
            }
            Self::ConflictingStdinSources { node } => write!(
                f,
                "execution_graph.nodes[{node}] has both a stdin reference and stdin value"
            ),
            Self::DanglingBoundaryRef { node, boundary } => {
                write!(
                    f,
                    "execution_graph.nodes[{node}] references missing boundary {boundary}"
                )
            }
            Self::InvalidExecutionInput { node } => {
                write!(f, "invalid execution input at node {node}")
            }
            Self::MissingExecutionEntry => write!(f, "execution graph has no valid entry node"),
            Self::ExecutionEdgeOrder { edge } => write!(
                f,
                "execution_graph.edges[{edge}] violates execution-node order"
            ),
            Self::ExecutionNodeWithoutIncoming { node } => {
                write!(f, "execution_graph.nodes[{node}] has no incoming edge")
            }
            Self::EffectRealmMismatch { effect } => {
                write!(f, "effects[{effect}] realm differs from its execution node")
            }
            Self::EmptyResourceParts { effect } => {
                write!(f, "effects[{effect}] has an empty join or union")
            }
            Self::InvalidPattern { effect } => {
                write!(f, "effects[{effect}] has an invalid filesystem pattern")
            }
            Self::EmptyPattern { effect } => {
                write!(f, "effects[{effect}] has an empty resource pattern")
            }
            Self::EmptyBoundaryDomains { boundary } => {
                write!(f, "boundaries[{boundary}] affects no domains")
            }
            Self::MalformedBoundaryReason { boundary, reason } => write!(
                f,
                "boundaries[{boundary}] reason {reason:?} is not lower snake case"
            ),
            Self::InvalidBoundaryDomain { boundary, domain } => {
                write!(f, "boundaries[{boundary}] names unknown domain {domain:?}")
            }
            Self::UnexplainedCoverage { domain } => {
                write!(f, "non-full coverage for {domain:?} has no boundary")
            }
            Self::InvalidCoverageGaps { domain } => write!(
                f,
                "coverage gaps for {domain:?} must exactly name its boundaries in ascending order"
            ),
            Self::UnclaimedBoundaryDomain { boundary, domain } => write!(
                f,
                "boundaries[{boundary}] domain {domain:?} has no coverage claim"
            ),
            Self::UnexplainedCausalityCoverage => {
                write!(f, "non-full causality coverage has no dataflow boundary")
            }
            Self::BoundaryContradictsCoverage { boundary, domain } => write!(
                f,
                "boundaries[{boundary}] declares opacity in {domain:?} but coverage is Full"
            ),
            Self::BoundaryResourceDomainMismatch { boundary, domain } => write!(
                f,
                "boundaries[{boundary}] affected resource has undeclared domain {domain:?}"
            ),
            Self::InvalidBoundaryResource { boundary } => {
                write!(f, "boundaries[{boundary}] has an invalid affected resource")
            }
            Self::NonCanonicalBoundaryResource { boundary } => write!(
                f,
                "boundaries[{boundary}] has a non-canonical affected resource"
            ),
            Self::InvalidBoundaryLimit { boundary, limit } => write!(
                f,
                "boundaries[{boundary}] has invalid limit attribution {limit:?}"
            ),
            Self::InvalidEnvironmentScope { boundary } => write!(
                f,
                "boundaries[{boundary}] cannot be scoped to the environment"
            ),
            Self::EmptyResourceIdentity { effect } => {
                write!(
                    f,
                    "effects[{effect}] has an empty concrete resource identity"
                )
            }
            Self::NonCanonicalResource { effect } => {
                write!(
                    f,
                    "effects[{effect}] has a non-canonical resource expression"
                )
            }
            Self::IncompatibleResourceFamily {
                effect,
                operation,
                identity,
            } => write!(
                f,
                "effects[{effect}] operation {operation:?} targets incompatible {identity} identity"
            ),
            Self::DuplicateOccurrenceId { node, id } => {
                write!(f, "causality.nodes[{node}] duplicates occurrence id {id}")
            }
            Self::CausalRealmMismatch { node } => write!(
                f,
                "causality.nodes[{node}] realm differs from its execution node"
            ),
            Self::CausalDanglingOccurrence { edge, id } => {
                write!(
                    f,
                    "causality.edges[{edge}] references missing occurrence {id}"
                )
            }
            Self::CausalTransferEndpoint { edge } => write!(
                f,
                "causality.edges[{edge}] is a resource_transfer between occurrences that are not both resource interactions"
            ),
            Self::InvalidCausalCardinality { context } => {
                write!(f, "{context} has an invalid cardinality")
            }
            Self::CausalOrder { context } => write!(f, "{context} has a noncanonical order"),
            Self::CausalInteractionEffectDangling { node, effect } => {
                write!(f, "causality.nodes[{node}] names missing effect {effect}")
            }
            Self::CausalInteractionEffectDuplicate { node, effect } => write!(
                f,
                "causality.nodes[{node}] names effect {effect}, which an earlier interaction names"
            ),
            Self::CausalInteractionEffectMismatch { node, effect } => write!(
                f,
                "causality.nodes[{node}] differs from effects[{effect}], the effect it names"
            ),
            Self::CausalInteractionMissing { effect } => write!(
                f,
                "effects[{effect}] has no resource interaction in a causality graph without a node-limit loss"
            ),
        }
    }
}
