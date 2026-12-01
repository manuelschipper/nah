//! Darwin arch chooses an architecture and edits only the child's environment.

use std::collections::{BTreeMap, BTreeSet};

use effinterp_proto::{ExecutionEdgeKind, ProvenanceRef, ResourceExpr};

use super::{WRAP_DOMAINS, nest_wrapped_command};
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::args::{FlagSpec, scan_leading_options};
use crate::models::common::{arg_node, unrecognized_arguments_boundary};
use crate::nest::{Transition, word_resource};

const ARCHITECTURES: &[&str] = &[
    "-32", "-64", "-arm64", "-arm64e", "-x86_64", "-x86_64h", "-i386",
];

pub(in crate::models) fn apply(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
) {
    let mut switches = ARCHITECTURES.to_vec();
    switches.extend(["-c", "-h"]);
    let parsed = scan_leading_options(
        ctx.argv,
        &FlagSpec {
            value_flags: &["-arch", "-d", "-e"],
            known_flags: &switches,
            allow_abbreviation: false,
        },
    );
    unrecognized_arguments_boundary(builder, model_node, &WRAP_DOMAINS, &parsed.unknown_flags);
    let Some(&(start, _)) = parsed.operands.first() else {
        return;
    };
    if parsed.has(&["-h"]) || !parsed.unknown_flags.is_empty() {
        return;
    }
    if !parsed.has(ARCHITECTURES) && !parsed.has(&["-arch"]) {
        // Without an explicit architecture, a preference may select another executable.
        crate::models::common::opaque_source(
            builder,
            model_node,
            "arch uses architecture preferences",
        );
        return;
    }
    if !parsed.has(&["-c", "-d", "-e"]) {
        nest_wrapped_command(builder, ctx, model_node, start as usize);
        return;
    }
    let mut environment = BTreeMap::new();
    let mut nodes = BTreeMap::new();
    let mut unsets = BTreeSet::new();
    let mut clears = false;
    for flag in parsed.flags {
        match flag.name {
            "-c" => {
                clears = true;
                environment.clear();
                nodes.clear();
                unsets.clear();
            }
            "-d" => {
                let Some(name) = flag.value.as_ref().and_then(crate::word::Word::as_literal) else {
                    crate::models::common::opaque_source(
                        builder,
                        model_node,
                        "arch unset name is unknown",
                    );
                    return;
                };
                environment.insert(name.to_owned(), None);
                nodes.remove(name);
                unsets.insert(name.to_owned());
            }
            "-e" => {
                let Some((name, value)) = flag
                    .value
                    .as_ref()
                    .and_then(crate::word::Word::split_assignment)
                else {
                    crate::models::common::opaque_source(
                        builder,
                        model_node,
                        "arch environment assignment is unknown",
                    );
                    return;
                };
                environment.insert(name.to_owned(), Some(word_resource(&value)));
                nodes.insert(
                    name.to_owned(),
                    arg_node(builder, ctx, flag.value_index.unwrap_or(flag.index)),
                );
                unsets.remove(name);
            }
            _ => {}
        }
    }
    let words = &ctx.argv[start as usize..];
    let argv_provenance = ctx.argv_provenance_range(builder, start as usize..ctx.argv.len());
    let arg = arg_node(builder, ctx, start);
    // posix_spawnp searches arch's PATH, even if the child gets a different one.
    let search_path = ctx
        .environment_value("PATH")
        .unwrap_or(ResourceExpr::Environment {
            name: "PATH".into(),
        });
    ctx.nest.nest(
        builder,
        Transition::exec(words.iter().map(word_resource).collect(), words.to_vec())
            .exec_cwd(ctx.cwd)
            .cwd(ctx.cwd_resource.clone(), ctx.cwd_node)
            .runtime_cwd(ctx.runtime_cwd)
            .stdin(ctx.stdin)
            .argv_provenance(Some(&argv_provenance))
            .kind(ExecutionEdgeKind::ToolModel)
            .environment(environment, nodes, unsets)
            .inherit_environment(!clears)
            .command_search_path(search_path),
        &[model_node, arg],
        ctx.depth,
    );
}
