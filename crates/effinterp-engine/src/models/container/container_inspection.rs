use effinterp_proto::{AttrValue, ProvenanceRef, ResourceExpr};

use super::daemon_transport::model_daemon_transport;
use super::{ROOT_VALUE_FLAGS, container_runtime};
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::args::{FlagSpec, inner_start, scan};
use crate::models::common::{Attrs, arg_effect};
use crate::word::Word;

/// A reviewed verb that reports the runtime's or its machines' state and
/// changes nothing. Returns whether the invocation is one with every
/// option read; verbs that start, stop, migrate or remove stay unmodeled.
pub(super) fn model_container_inspection(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    global_end: usize,
    sub: &str,
    verb_index: usize,
) -> bool {
    let podman = container_runtime(ctx) == "podman";
    let verb = |offset: usize| ctx.argv.get(verb_index + offset).and_then(Word::as_literal);
    // The words after the subcommand that name the verb, its value options
    // and switches, whether operands name what to report, and whether the
    // report comes from the daemon. Machines and connections are the
    // Podman client's own records.
    let (words, values, switches, named, daemon): (usize, &[&str], &[&str], bool, bool) =
        match (sub, verb(0), verb(1)) {
            ("info", _, _) => (0, &["--format", "-f"], &["--debug", "-D"], false, true),
            ("system", Some("info"), _) => {
                (1, &["--format", "-f"], &["--debug", "-D"], false, true)
            }
            ("system", Some("df"), _) => (1, &["--format"], &["--verbose", "-v"], false, true),
            ("system", Some("connection"), Some("list" | "ls")) if podman => {
                (2, &["--format", "-f"], &["--quiet", "-q"], false, false)
            }
            ("machine", Some("list" | "ls"), _) if podman => (
                1,
                &["--format"],
                &["--noheading", "-n", "--quiet", "-q", "--all-providers"],
                false,
                false,
            ),
            ("machine", Some("inspect"), _) if podman => (1, &["--format"], &[], true, false),
            ("machine", Some("info"), _) if podman => (1, &["--format", "-f"], &[], false, false),
            _ => return false,
        };
    // The last verb word stands where the scanner expects the program.
    let rest = &ctx.argv[verb_index + words - 1..];
    let scanned = scan(
        rest,
        &FlagSpec {
            allow_abbreviation: false,
            value_flags: values,
            known_flags: switches,
        },
    );
    if rest.iter().any(|word| word.as_literal().is_none())
        || scanned.dashdash.is_some()
        || !scanned.unknown_flags.is_empty()
        || (!named && !scanned.operands.is_empty())
        || scanned
            .flags
            .iter()
            .any(|flag| values.contains(&flag.name) && flag.value.is_none())
    {
        return false;
    }
    if daemon {
        model_daemon_transport(builder, ctx, model_node, global_end);
    }
    true
}

/// The running-container listing is modeled only for the selection recognized by `ps_outputs_all_running_containers`.
pub(super) fn emit_running_container_selection(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    sub_index: usize,
) {
    arg_effect(
        builder,
        ctx,
        model_node,
        sub_index as u32,
        "container.resource.read",
        ResourceExpr::Pattern {
            pattern: effinterp_proto::ResourcePattern::Container {
                runtime: effinterp_proto::Field::Exact {
                    value: container_runtime(ctx),
                },
                name_glob: Some("*".into()),
                image_glob: None,
            },
        },
        Attrs::from([
            ("selection".into(), AttrValue::String("running".into())),
            ("all".into(), AttrValue::Bool(true)),
        ]),
    );
}

/// Only a quiet list of all running containers can supply the downstream selection.
pub(super) fn ps_outputs_all_running_containers(argv: &[Word]) -> bool {
    let (sub_index, _) = inner_start(argv, 1, &ROOT_VALUE_FLAGS, false);
    if argv.get(sub_index).and_then(Word::as_literal) != Some("ps") {
        return false;
    }
    let parsed = scan(
        &argv[sub_index..],
        &FlagSpec {
            allow_abbreviation: false,
            value_flags: &["--filter", "-f"],
            known_flags: &["--quiet", "-q", "--all", "-a"],
        },
    );
    if !parsed.unknown_flags.is_empty() || !parsed.operands.is_empty() {
        return false;
    }
    let quiet = parsed
        .flags
        .iter()
        .any(|flag| matches!(flag.name, "--quiet" | "-q") && flag.value.is_none());
    let all = parsed
        .flags
        .iter()
        .any(|flag| matches!(flag.name, "--all" | "-a"));
    quiet
        && !all
        && parsed
            .flags
            .iter()
            .filter(|flag| matches!(flag.name, "--filter" | "-f"))
            .all(|flag| flag.value.as_ref().and_then(Word::as_literal) == Some("status=running"))
}
