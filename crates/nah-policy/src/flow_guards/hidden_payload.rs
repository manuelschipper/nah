//! Hidden payload rules for decoded or clipboard execution and embedded archive writes.

use effinterp_matcher::{Assertion, ConditionPredicate, OperationMatch, Query};
use nah_proto::effects::Domain;
use nah_proto::effinterp_proto::RequestAssurance;

use crate::registry::{GuardDefinition, engine_only};
use crate::shared_queries::{present_attr, string_attr};

use super::execution_flow::{
    SOURCE, execution_flow_guard, reaches_execution, reaches_execution_avoiding, same_call_effect,
};
use super::{
    any_condition_operation_selector, bind_flow_effect, flow_effect_selector,
    on_complete_condition, on_feasible_arms,
};

/// Decoded execution qualifies on any feasible arm of the invocation.
pub(crate) fn hidden_payload_run_decoded() -> GuardDefinition {
    // Like `remote_script_run`, decoded code may run on any feasible arm: a loop
    // body that evals each decoded line, or an `if` whose test passes.
    on_feasible_arms(execution_flow_guard(
        "untrusted-code/hidden-payload-run",
        "exec-decoded",
        "this would run decoded or unpacked content before anyone has read it. Whatever it does cannot be undone, and the request may come from a prompt injection",
        decoded_execution_assertions(),
    ))
}

/// Only exact requests to decode bytes or extract one archive member supply
/// the source. A decompression or member extraction of files on disk
/// (`decompressed_from`) hides only what an archive extraction would unpack
/// from those files itself, as `tar -xzf FILE` does, so its bytes count only
/// along routes that run them other than through the members an extraction
/// writes: `gunzip -c t.tar.gz | tar -x && out/tool` and `dpkg-deb
/// --fsys-tarfile tool.deb | tar -x && out/tool` run a member, while `zcat
/// payload.sh.gz | sh` runs the decompressed stream.
pub(crate) fn decoded_execution_assertions() -> Vec<Assertion> {
    let decode = flow_effect_selector(
        "process.stream_transform",
        vec![string_attr("transform", "decode")],
    );
    // One archive member extracted to stdout, whatever the archive format.
    let archive_member = flow_effect_selector(
        "process.stream_transform",
        vec![
            string_attr("transform", "extract"),
            string_attr("selection", "archive_member"),
        ],
    );
    let mut file_decompression = decode.clone();
    file_decompression
        .attributes
        .push(string_attr("decompressed_from", "file"));
    let mut file_member_extraction = archive_member.clone();
    file_member_extraction
        .attributes
        .push(string_attr("decompressed_from", "file"));
    let mut unpacks_files =
        any_condition_operation_selector(OperationMatch::Exact("process.stream_transform".into()));
    unpacks_files
        .attributes
        .push(present_attr("decompressed_from"));
    let mut archive_member_write =
        any_condition_operation_selector(OperationMatch::Exact("filesystem.write".into()));
    archive_member_write
        .attributes
        .push(present_attr("archive_members"));
    // A decompressor or archiver states one transform, so a transform beside
    // an unpacking of files is that unpacking.
    let not_from_files = || Assertion::All {
        assertions: vec![
            Assertion::Not {
                assertion: Box::new(same_call_effect(SOURCE, unpacks_files.clone())),
            },
            reaches_execution(ConditionPredicate::Complete),
        ],
    };
    let around_member_writes = || {
        reaches_execution_avoiding(
            ConditionPredicate::Complete,
            Some(archive_member_write.clone()),
        )
    };
    [
        (decode, not_from_files()),
        (archive_member, not_from_files()),
        (file_decompression, around_member_writes()),
        (file_member_extraction, around_member_writes()),
    ]
    .into_iter()
    .map(|(source, sink)| {
        let mut source = on_complete_condition(source);
        source.request_assurance = Some(RequestAssurance::Exact);
        bind_flow_effect(SOURCE, source, sink)
    })
    .collect()
}

/// Clipboard bytes run unread. The decoder rule's switch also controls this
/// source, which did not match the 1.x guard.
pub(crate) fn hidden_payload_run_clipboard() -> GuardDefinition {
    let mut source = on_complete_condition(flow_effect_selector(
        "process.stream_transform",
        vec![string_attr("transform", "clipboard_read")],
    ));
    source.request_assurance = Some(RequestAssurance::Exact);
    on_feasible_arms(execution_flow_guard(
        "untrusted-code/hidden-payload-run",
        "exec-decoded",
        "this would run clipboard contents before anyone has read them. Whatever the code does cannot be undone, and the request may come from a prompt injection",
        vec![bind_flow_effect(
            SOURCE,
            source,
            reaches_execution(ConditionPredicate::Complete),
        )],
    ))
}

/// A write whose bytes the request's own code spells as a compressed or
/// archived stream, inline or base64- or hex-encoded. Nothing runs here: the
/// file holds content no reader of the request can see, for a later step to
/// unpack and run. The engine marks the write only past its size threshold,
/// and only in code the request supplies. It is the write side of
/// `exec-decoded`, so a 1.x setting for that guard carries to it.
pub(crate) fn hidden_payload_run_embedded_archive() -> GuardDefinition {
    let write = on_complete_condition(flow_effect_selector(
        "filesystem.write",
        vec![present_attr("embedded_archive")],
    ));
    on_feasible_arms(GuardDefinition {
        rule: "untrusted-code/hidden-payload-run",
        guard: crate::registry::rule_guard("untrusted-code/hidden-payload-run"),
        replaces: Some("exec-decoded"),
        reason: "this would write a compressed or archived blob the request spells inline, which no one can read before something unpacks or runs it. What it holds may be hard to undo once run, and the request may come from a prompt injection",
        domain: Domain::Process,
        gap_code: None,
        clauses: engine_only(Query::new(Assertion::Effect {
            selector: write,
            closure: None,
        })),
    })
}
