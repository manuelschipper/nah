use serde::{Deserialize, Serialize};

/// The execution context an effect occurs in. A resource path means different
/// things in different realms — container `/etc/passwd` is not host
/// `/etc/passwd` — so every effect carries the realm it happened in, and a
/// consumer must not conflate the same identity across realms.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "realm", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExecutionRealm {
    /// The analyzed host itself.
    #[default]
    Host,
    /// Inside a container instance.
    Container { runtime: String, name: String },
    /// Inside a Kubernetes pod container.
    Kubernetes {
        #[serde(skip_serializing_if = "Option::is_none")]
        namespace: Option<String>,
        pod: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        container: Option<String>,
    },
    /// Under a changed filesystem root; `host_root` is where that root lives
    /// on the host, when known.
    Chroot {
        #[serde(skip_serializing_if = "Option::is_none")]
        host_root: Option<String>,
    },
    /// On a remote host reached over the network.
    Remote { endpoint: String },
}

impl ExecutionRealm {
    pub fn is_host(&self) -> bool {
        matches!(self, ExecutionRealm::Host)
    }
}

/// Whose process table the processes an execution starts draw on, and
/// whether the plan establishes a limit on how many it may start. Unbounded
/// process growth exhausts this machine only where this is `Host`.
///
/// It belongs to the execution, not the realm's identity: two executions in
/// one container may be started with different limits, and a container on
/// a remote daemon has the same name as a local one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProcessTable {
    /// This machine's kernel, under no process-count limit the plan
    /// establishes: the host itself, a chroot, a local container started
    /// without a limit the invocation states.
    #[default]
    Host,
    /// This machine's kernel, under a process-count limit the invocation
    /// itself sets, such as `docker run --pids-limit 100`.
    HostLimited,
    /// Another machine's kernel: a remote host, or a container on a remote
    /// container daemon.
    Separate,
    /// The plan cannot establish which kernel runs the execution.
    Unknown,
}

impl ProcessTable {
    pub fn is_host(&self) -> bool {
        matches!(self, ProcessTable::Host)
    }

    /// The process table of an execution that enters `realm` from one whose
    /// table is `parent`, when the model entering it states nothing more. A
    /// chroot changes only the filesystem root, so it keeps its parent's
    /// table; a container's kernel is the entering model's to state.
    pub fn entering(realm: &ExecutionRealm, parent: ProcessTable) -> ProcessTable {
        match realm {
            ExecutionRealm::Host => ProcessTable::Host,
            ExecutionRealm::Chroot { .. } => parent,
            ExecutionRealm::Remote { .. } => ProcessTable::Separate,
            ExecutionRealm::Container { .. } | ExecutionRealm::Kubernetes { .. } => {
                ProcessTable::Unknown
            }
        }
    }
}
