use effinterp_proto::{ProvenanceKind, ProvenanceRef};

use crate::builder::PlanBuilder;

/// The marker a command applies through when it may start later than the
/// call, or run again later: a Slurm job waiting in the queue for its
/// allocation, a job `at` or a `systemd-run` timer starts, what `watch`
/// reruns, and a shell command after a `sleep` or in a loop that repeats
/// (`ShellEnv::delayed`). What the call sees of the files now may not be
/// what the command meets.
pub const DEFERRED_LAUNCH_MODEL: &str = "process/deferred-launch@v0";

/// Mark a deferred launch whose runtime state may differ from the state at this call.
pub(crate) fn deferred_launch(builder: &mut PlanBuilder, node: ProvenanceRef) -> ProvenanceRef {
    builder.node(
        ProvenanceKind::ModelApplication {
            model: DEFERRED_LAUNCH_MODEL.to_string(),
        },
        &[node],
    )
}

/// The marker a command applies through when it may still be running, or
/// not yet started, once the call returns: a Slurm batch job, which sbatch
/// queues and does not wait for, and a command in a shell background job,
/// which the shell does not wait for at its end.
pub const DETACHED_LAUNCH_MODEL: &str = "process/detached-launch@v0";
