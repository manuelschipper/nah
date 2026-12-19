//! The `process.code_execution` evidence a script interpreter states when a
//! construct of its script starts processes without end, which
//! `machine/fork-bomb` reads: an unbounded loop that launches a background
//! process every time round (`source` `loop`), or a script or function that
//! runs itself again in a new process on every level (`source` `function`,
//! with `process_growth`). Every frontend states it here: the shell for its
//! loops, recursive functions and scripts that relaunch themselves,
//! PowerShell for its loops and functions, cmd for its batch files.

use effinterp_proto::{
    AttrValue, Effect, ExecutionRealm, Modality, Operation, ProvenanceRef, RequestAssurance,
    ResourceExpr, ResourceIdentity,
};

use crate::builder::PlanBuilder;

/// The construct that keeps starting processes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProcessGrowthSource {
    /// A loop nothing ends that starts a background process each time round.
    Loop,
    /// A recursion: a function or script that runs itself again.
    Function,
}

/// One construct's process growth.
pub(crate) struct ProcessGrowth {
    /// The interpreter process running the construct.
    pub(crate) process: ResourceIdentity,
    /// Where that process runs.
    pub(crate) realm: ExecutionRealm,
    pub(crate) source: ProcessGrowthSource,
    /// The recursion keeps a background launch on every level, so its
    /// processes multiply rather than replace one another.
    pub(crate) grows: bool,
}

/// The process identity of a script interpreter named `interpreter`, with
/// no path, arguments or working directory of its own.
pub(crate) fn interpreter_process(interpreter: &str) -> ResourceIdentity {
    ResourceIdentity::Process {
        executable: interpreter.into(),
        path: None,
        argv: Vec::new(),
        cwd: None,
    }
}

/// State the process growth of one construct, citing `provenance`.
pub(crate) fn state_process_growth(
    builder: &mut PlanBuilder,
    growth: ProcessGrowth,
    provenance: Vec<ProvenanceRef>,
) {
    let source = match growth.source {
        ProcessGrowthSource::Loop => "loop",
        ProcessGrowthSource::Function => "function",
    };
    let mut attributes =
        crate::models::common::Attrs::from([("source".into(), AttrValue::String(source.into()))]);
    if growth.grows {
        attributes.insert(
            "process_growth".into(),
            AttrValue::String("unbounded_background_recursion".into()),
        );
    }
    builder.effect(Effect {
        id: Default::default(),
        operation: Operation::new("process.code_execution"),
        resource: ResourceExpr::Concrete {
            identity: growth.process,
        },
        attributes,
        modality: Modality::May,
        request_assurance: RequestAssurance::Conservative,
        realm: growth.realm,
        condition: None,
        execution: Default::default(),
        provenance,
    });
}
