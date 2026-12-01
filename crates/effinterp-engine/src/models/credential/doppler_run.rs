//! Doppler run binds the fetched secrets to the child's environment even when their names are unknown.

use super::credential_cli_args::{CredentialArgs, credential_request_args, strict_credential_args};
use super::credential_effects::{credential_unmodeled_subcommand, emit_credential_effects};
use super::credential_resource::credential_resource;
use super::{CREDENTIAL_READ, CREDENTIAL_READ_REQUEST};
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::{Attrs, arg_node};
use crate::word::Word;
use effinterp_proto::{AttrValue, Port, ProvenanceRef};
use std::collections::BTreeMap;

/// `doppler run [options] -- command…` and `doppler run [options] --command
/// STRING` fetch the selected config's secrets and run the command with each
/// one added to its environment under a name the invocation does not state.
/// The child's environment records the read as its injection, so a read of
/// that environment reaching output discloses the secrets. Mounts and fallback
/// files change where the secrets land, and stay unmodeled.
pub(super) fn doppler_run(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
    store: Option<&Word>,
) {
    const VALUES: &[&str] = &[
        "--project",
        "-p",
        "--config",
        "-c",
        "--token",
        "-t",
        "--configuration",
        "--config-dir",
        "--scope",
        "--api-host",
        "--command",
    ];
    // These controls can change which values reach the child, or replace
    // environment injection altogether. Keep them in the request audit.
    const ROUTING: &[&str] = &[
        "--mount",
        "--mount-template",
        "--fallback",
        "--fallback-only",
        "--offline",
        "--only-secrets",
        "--name-transformer",
        "--preserve-env",
    ];
    const SWITCHES: &[&str] = &["--no-fallback", "--no-cache", "--no-read-env"];
    let separator = ctx
        .argv
        .iter()
        .position(|word| word.as_literal() == Some("--"));
    // The word that selects the child (`--` or `--command`) and the first
    // word naming it.
    let prefix = &ctx.argv[..separator.unwrap_or(ctx.argv.len())];
    let stated =
        credential_request_args(builder, node, prefix, VALUES, &[SWITCHES, ROUTING].concat());
    let args = CredentialArgs::parse(&stated, VALUES);
    if args.operands.len() != 1 || !strict_credential_args(&stated, VALUES, SWITCHES) {
        credential_unmodeled_subcommand(builder, node);
        return;
    }
    let (words, option_index, child_index) = match separator {
        Some(separator) if args.flag("--command").is_none() => {
            (ctx.argv[separator + 1..].to_vec(), separator, separator + 1)
        }
        Some(_) => (Vec::new(), 0, 0),
        None => doppler_command(ctx.argv, &args),
    };
    if words.is_empty() {
        credential_unmodeled_subcommand(builder, node);
        return;
    }
    let mut attrs = Attrs::new();
    let request_exact = true;
    attrs.insert("mode".into(), AttrValue::String("value".into()));
    attrs.insert("workflow".into(), AttrValue::String("run".into()));
    attrs.insert("purpose".into(), AttrValue::String("program_input".into()));
    attrs.insert("selector".into(), AttrValue::String("store".into()));
    let start = builder.effects_len() as u32;
    emit_credential_effects(
        builder,
        ctx,
        node,
        CREDENTIAL_READ,
        vec![credential_resource("doppler", store, None)],
        attrs,
        request_exact,
    );
    let reads = (start..builder.effects_len() as u32)
        .filter(|effect| {
            matches!(
                builder.effect_operation(*effect as usize),
                Some(CREDENTIAL_READ | CREDENTIAL_READ_REQUEST)
            )
        })
        .collect::<Vec<_>>();
    let producer = builder.pending_flow_stage(crate::flow::FlowStage {
        execution: Some(builder.current_execution()),
        effects: reads.clone(),
        bindings: reads
            .iter()
            .map(|read| crate::flow::PortBinding {
                assurance: effinterp_proto::CausalAssurance::Exact,
                from: crate::flow::BindEnd::Effect(*read),
                to: crate::flow::BindEnd::Port(Port::Stdout),
            })
            .collect(),
        provenance: vec![node],
    }) as u32;
    let injection = arg_node(builder, ctx, option_index as u32);
    builder.register_environment_value_producers(
        injection,
        &[crate::flow::FlowRef {
            stage: producer,
            port: Port::Stdout,
        }],
    );
    let arg = arg_node(builder, ctx, child_index as u32);
    let argv_provenance = if separator.is_some() {
        ctx.argv_provenance_range(builder, child_index..ctx.argv.len())
    } else {
        vec![ctx.argv_provenance_at(builder, child_index); words.len()]
    };
    let (cwd, cwd_resource, runtime_cwd, cwd_node) = ctx.command_cwd(builder, None);
    ctx.nest.nest(
        builder,
        crate::nest::Transition::exec(
            words.iter().map(crate::nest::word_resource).collect(),
            words.to_vec(),
        )
        .exec_cwd(cwd.as_deref())
        .cwd(cwd_resource, cwd_node)
        .stdin(ctx.stdin)
        .runtime_cwd(runtime_cwd.as_deref())
        .argv_provenance(Some(argv_provenance.as_slice()))
        .kind(effinterp_proto::ExecutionEdgeKind::ToolModel)
        .environment(
            BTreeMap::new(),
            BTreeMap::from([(crate::nest::INJECTED_ENVIRONMENT.to_string(), injection)]),
            Default::default(),
        ),
        &[node, arg],
        ctx.depth,
    );
}

// Doppler runs a `--command` string through `$SHELL -c` when SHELL names bash,
// dash, fish, zsh, ksh, csh or tcsh, and through `sh -c` otherwise. Nah does
// not observe SHELL, so only a string without shell syntax, which each of those
// shells splits into the same plain words, resolves: to those words, with the
// indices of the option and of the argument holding them. Anything else
// resolves to no words.
fn doppler_command(argv: &[Word], args: &CredentialArgs) -> (Vec<Word>, usize, usize) {
    let Some(index) = argv.iter().position(|word| {
        word.as_literal()
            .is_some_and(|text| text == "--command" || text.starts_with("--command="))
    }) else {
        return (Vec::new(), 0, 0);
    };
    let Some(command) = args.flag("--command").and_then(Word::as_literal) else {
        return (Vec::new(), 0, 0);
    };
    // A newline would end the command, so only blanks separate words.
    let words: Vec<_> = command
        .split([' ', '\t'])
        .filter(|word| !word.is_empty())
        .collect();
    let plain = words.iter().enumerate().all(|(position, word)| {
        word.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'_' | b'.' | b'/' | b':' | b',' | b'+' | b'-')
                // csh would run `NAME=value` as a command, not an assignment.
                || byte == b'=' && position > 0
        })
    });
    if !plain {
        return (Vec::new(), 0, 0);
    }
    let value = index + usize::from(!argv[index].as_literal().unwrap().contains('='));
    (words.into_iter().map(Word::literal).collect(), index, value)
}
