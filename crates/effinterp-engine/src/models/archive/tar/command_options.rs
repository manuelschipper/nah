use std::collections::BTreeMap;

use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain, ProvenanceRef,
};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::{
    arg_node, code_execution, nest_remote_shell, opaque_source_with_provenance,
};
use crate::word::Word;

use super::archive_endpoint::TarArchiveEndpoint;
use super::environment::split_tar_options;
use super::{TarDialect, TarMode};

#[derive(Default)]
pub(super) struct TarCommandOptions {
    pub(super) spawns: Vec<String>,
    pub(super) spawned_commands: BTreeMap<char, (u32, Word)>,
    pub(super) checkpoint_commands: Vec<(u32, Word)>,
    pub(super) to_command: Option<(u32, Word)>,
    pub(super) rmt_command: Option<(u32, Word)>,
    pub(super) rsh_command: Option<(u32, Word)>,
}

/// Command options reach a shell or an argv parser according to the operation.
pub(super) fn emit_tar_command_options<'a>(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    mode: TarMode,
    dialect: TarDialect,
    endpoints: impl IntoIterator<Item = &'a TarArchiveEndpoint>,
    options: TarCommandOptions,
) {
    let TarCommandOptions {
        spawns,
        mut spawned_commands,
        checkpoint_commands,
        to_command,
        rmt_command,
        rsh_command,
    } = options;
    if let Some(command) = to_command {
        spawned_commands.insert('T', command);
    }
    for (kind, (index, command)) in spawned_commands.into_iter().chain(
        checkpoint_commands
            .into_iter()
            .map(|command| ('Q', command)),
    ) {
        let argument = arg_node(builder, ctx, index);
        code_execution(
            effinterp_proto::RequestAssurance::Conservative,
            builder,
            ctx,
            model_node,
            Some(index),
            "argument",
            Default::default(),
        );
        let Some(source) = command.as_literal() else {
            let option = match kind {
                'I' => "--use-compress-program/-I",
                'F' => "--info-script/--new-volume-script/-F",
                'T' => "--to-command",
                _ => "--checkpoint-action",
            };
            opaque_source_with_provenance(
                builder,
                &[model_node, argument],
                &["environment", "filesystem", "network", "process"],
                &format!("tar {option} command is not statically recoverable"),
            );
            continue;
        };
        if kind == 'I' && (dialect == TarDialect::Bsd || !mode.writes_members()) {
            let argv = if dialect == TarDialect::Bsd {
                bsd_compressor_argv(source)
            } else {
                // GNU's read-side decompressor uses wordsplit with the
                // environment and appends -d before execvp.
                (!source.contains('$'))
                    .then(|| split_tar_options(source))
                    .flatten()
                    .filter(|argv| !argv.is_empty())
                    .map(|mut argv| {
                        argv.push(Word::literal("-d"));
                        argv
                    })
            };
            if let Some(argv) = argv {
                ctx.nest_exec(builder, &argv, ctx.cwd, None, &[model_node, argument]);
            } else {
                opaque_source_with_provenance(
                    builder,
                    &[model_node, argument],
                    &["environment", "filesystem", "network", "process"],
                    "tar --use-compress-program argv is not statically recoverable",
                );
            }
            continue;
        }
        ctx.nest_subject(
            builder,
            effinterp_proto::Subject::Shell {
                source: source.to_string(),
                cwd: ctx.cwd.map(str::to_string),
                context: Default::default(),
            },
            &[model_node, argument],
        );
    }
    for endpoint in endpoints {
        let Some(host) = &endpoint.remote_host else {
            continue;
        };
        if let Some((index, command)) = &rsh_command {
            let argument = arg_node(builder, ctx, *index);
            let mut provenance = vec![model_node, argument];
            if let Some((index, _)) = &rmt_command {
                provenance.push(arg_node(builder, ctx, *index));
            }
            // rsh-command is a program name; rmt-command is its remote command.
            let mut words = vec![command.clone(), Word::literal(host)];
            if let Some(user) = endpoint
                .archive
                .as_ref()
                .and_then(|(_, value)| value.as_literal())
                .and_then(|value| value.split_once(':'))
                .and_then(|(host, _)| host.rsplit_once('@'))
                .map(|(user, _)| user)
            {
                words.extend([Word::literal("-l"), Word::literal(user)]);
            }
            words.push(rmt_command.as_ref().map_or_else(
                || Word::new(vec![crate::word::WordPart::Unknown]),
                |(_, command)| command.clone(),
            ));
            ctx.nest_exec(builder, &words, ctx.cwd, None, &provenance);
        } else if let Some((index, command)) = &rmt_command {
            let argument = arg_node(builder, ctx, *index);
            if let Some(source) = command.as_literal() {
                nest_remote_shell(
                    builder,
                    ctx,
                    &[model_node, argument],
                    source.to_string(),
                    host.clone(),
                );
            } else {
                opaque_source_with_provenance(
                    builder,
                    &[model_node, argument],
                    &["environment", "filesystem", "network", "process"],
                    "tar remote tape command is not statically recoverable",
                );
            }
        }
        builder.declare_coverage(Domain::new("network"), CoverageLevel::Full);
    }
    if !spawns.is_empty() {
        builder.boundary(Boundary {
            reason: BoundaryReason::UNMODELED_SUBPROCESS,
            class: BoundaryClass::Unmodeled,
            scope: BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: crate::builder::KNOWN_DOMAINS
                .iter()
                .map(|d| Domain::new(*d))
                .collect(),
            provenance: vec![model_node],
            limit: None,
            detail: Some(format!("tar executes a command via {}", spawns.join(", "))),
        });
    }
}

// libarchive's archive_cmdline.c splits on spaces, double quotes group
// characters, and backslashes quote the next character.
fn bsd_compressor_argv(command: &str) -> Option<Vec<Word>> {
    let mut words = Vec::new();
    let mut chars = command.chars().peekable();
    while chars.next_if_eq(&' ').is_some() {}
    while chars.peek().is_some() {
        let mut word = String::new();
        let mut quoted = false;
        while let Some(ch) = chars.next() {
            match ch {
                '\\' => word.extend(chars.next()),
                '"' => quoted = !quoted,
                ' ' if !quoted => break,
                _ => word.push(ch),
            }
        }
        if quoted {
            return None;
        }
        words.push(Word::literal(word));
        while chars.next_if_eq(&' ').is_some() {}
    }
    (!words.is_empty()).then_some(words)
}
