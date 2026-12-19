//! A literal read-back: a read of a file the same call has just written
//! whole from its own literal text, as in `echo "PORT=8080" > .env.local &&
//! cat .env.local`. What such a read takes is that text, which the request
//! already shows, so it discloses nothing the request does not.

use effinterp_engine::ShellCommandOrder;
use effinterp_proto::{
    AttrValue, ByteSpan, Effect, ProvenanceKind, RequestAssurance, ResourceExpr, ResourceIdentity,
    Subject,
};
use nah_proto::labels::lexical_path::{PathIdentity, same_path};
use nah_proto::observation::PathKind;

use super::shell_order::{AfterDelete, entry_launch_span, shell_effects_spelled_in_order};
use crate::plan_view::PlanView;

/// Whether the host read at `read_index` takes back only the literal text an
/// earlier write of the same call put in the file: a literal read-back.
///
/// - The file is one concrete path, as both effects spell it before links
///   are followed, that the host observed at call start as a regular file or
///   missing, with no link on the way to it.
/// - One redirection of the request's own script writes it whole from the
///   request's literal text (`written_content`, `written_content_complete`,
///   `written_file_complete`, `written_from_subject`), as an exact request.
/// - Nothing else that may run before the read's command has finished can
///   change any file: every other effect there only reads or starts a program
///   whose identity is established (`identity_established`), and every gap,
///   of any domain, starts only after it.
/// - Each is a lone command at the top level of the script, outside every
///   subshell, group, pipeline and loop, and the write finishes before the
///   read starts, with no background job, function or sourced file that
///   could reorder them.
/// - The read runs only after the write succeeded, or it follows the write
///   unconditionally over a file observed missing, so a failed write leaves
///   nothing earlier to read.
///
/// Another file the same command reads is judged on its own.
/// Excuse check: any gap that can run before the read's command has
/// finished defeats it.
pub(super) fn reads_back_literal_write(
    view: &PlanView<'_>,
    read_index: usize,
    identity_established: &dyn Fn(usize) -> bool,
) -> bool {
    let plan = view.plan();
    let read = &plan.effects[read_index];
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path },
    } = &read.resource
    else {
        return false;
    };
    if read.operation.as_str() != "filesystem.read"
        || !read.realm.is_host()
        || !identity_established(read_index)
        || !names_spelled_path(view, read, path)
    {
        return false;
    }
    let Some(observed) = view.observed_path(path) else {
        return false;
    };
    let identity = PathIdentity::new(view.authority().platform(), observed.folds_case());
    if !matches!(observed.kind(), PathKind::File | PathKind::Missing)
        || !observed
            .realpath()
            .is_some_and(|real| same_path(path, real.as_str(), identity))
    {
        return false;
    }
    let Some(after) = AfterDelete::new(view, read) else {
        return false;
    };
    let earlier_changes = plan
        .effects
        .iter()
        .enumerate()
        .filter(|(index, effect)| {
            *index != read_index
                && !after.effect(effect)
                && !match effect.operation.as_str() {
                    "filesystem.read" | "environment.read" | "process.code_execution" => true,
                    "process.exec" => identity_established(*index),
                    _ => false,
                }
        })
        .collect::<Vec<_>>();
    let [(write_index, write)] = earlier_changes.as_slice() else {
        return false;
    };
    if write.execution != plan.execution_graph.entry
        || !writes_literal_file(write, read)
        || !names_spelled_path(view, write, path)
        || !identity_established(*write_index)
        || !view
            .boundaries()
            .all(|(index, boundary)| after.boundary(index, boundary))
        || !shell_effects_spelled_in_order(plan, write, read)
    {
        return false;
    }
    let Some((write_command, read_command)) = top_level_commands(view, write, read) else {
        return false;
    };
    // Only the write's success makes its text the file's. Over a missing
    // file a failed write leaves nothing to read, so the read may also follow
    // it unconditionally; one that runs only when the write failed (`||`) is
    // no read-back.
    success_precedes(view, write_command, read_command)
        || observed.kind() == PathKind::Missing && read.condition.is_none()
}

/// Whether `effect` names `path` as the request spells it: the engine did
/// not reach it by following a link at the path it observed (it rewrites a
/// link's effects to the file the link leads to).
fn names_spelled_path(view: &PlanView<'_>, effect: &Effect, path: &str) -> bool {
    crate::observation_request::effect_path_observation(view.plan(), effect)
        .is_none_or(|(observed, _)| observed == path)
}

/// Whether `write` puts only the request's literal text in the file `read`
/// reads, replacing all it held.
fn writes_literal_file(write: &Effect, read: &Effect) -> bool {
    let flag = |name| write.attributes.get(name) == Some(&AttrValue::Bool(true));
    write.operation.as_str() == "filesystem.write"
        && write.realm.is_host()
        && write.resource == read.resource
        && write.request_assurance == RequestAssurance::Exact
        && matches!(
            write.attributes.get("written_content"),
            Some(AttrValue::String(_))
        )
        && flag("written_content_complete")
        && flag("written_file_complete")
        && flag("written_from_subject")
}

/// The spans of the commands that make `write` (a redirection of the
/// request's own script) and `read`, each a lone command at the top level of
/// that script: outside every subshell, group, pipeline and loop.
fn top_level_commands(
    view: &PlanView<'_>,
    write: &Effect,
    read: &Effect,
) -> Option<(ByteSpan, ByteSpan)> {
    let plan = view.plan();
    let order = view.entry_shell_order()?;
    let write_command = write.provenance.iter().find_map(|reference| {
        let node = plan.provenance.get(reference.0 as usize)?;
        match node.kind {
            ProvenanceKind::SourceSpan { start, .. } if node.antecedents.is_empty() => {
                order.top_level_command_at(start)
            }
            _ => None,
        }
    })?;
    let read_command = entry_launch_span(view, read.execution)?;
    (order.top_level_command_at(read_command.start) == Some(read_command))
        .then_some((write_command, read_command))
}

/// Whether the request's own script reaches the command `later` only
/// through the success of the command `first`.
fn success_precedes(view: &PlanView<'_>, first: ByteSpan, later: ByteSpan) -> bool {
    match &view.plan().subject {
        Subject::Shell { source, .. } => ShellCommandOrder::success_precedes(source, first, later),
        _ => false,
    }
}
