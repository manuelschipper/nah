use effinterp_proto::{CoverageLevel, Domain, ProvenanceRef};

use super::container_cleanup::emit_container_cleanup;
use super::container_execution::{ContainerRunMode, model_container_exec, model_container_run};
use super::container_lifecycle::model_container_lifecycle;
use super::daemon_transport::DaemonTransport;
use crate::builder::PlanBuilder;
use crate::models::args::{
    DOCKER_EXEC, DOCKER_RUN, FlagSpec, inner_start, parse_go_cli_bool, scan_pflag,
};
use crate::models::common::unrecognized_arguments_boundary;
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;

/// The nerdctl model owner handles every invocation outside the reviewed lifecycle and launch forms.
pub(in crate::models) fn with_nerdctl_runtime_effects(
    owner: Box<dyn CommandModel>,
) -> Box<dyn CommandModel> {
    Box::new(Nerdctl { owner })
}

struct Nerdctl {
    owner: Box<dyn CommandModel>,
}

impl CommandModel for Nerdctl {
    fn id(&self) -> &'static str {
        self.owner.id()
    }

    fn command_names(&self) -> &'static [&'static str] {
        self.owner.command_names()
    }

    fn domains(&self) -> &'static [&'static str] {
        self.owner.domains()
    }

    fn declaration_digest(&self) -> Option<&str> {
        self.owner.declaration_digest()
    }

    fn matches_subcommand(&self, argv: &[Word], name: &str) -> bool {
        self.owner.matches_subcommand(argv, name)
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model: ProvenanceRef) {
        // nerdctl's own global options may precede the subcommand
        // (`nerdctl -n k8s.io exec ...`); any other leaves it to the owner.
        let (sub_index, _) = inner_start(ctx.argv, 1, &NERDCTL_ROOT_VALUE_FLAGS, false);
        let switches = &[
            NERDCTL_PERSISTENT_SWITCHES,
            &["--help", "-h", "--version", "-v"],
        ]
        .concat();
        let global = scan_pflag(
            &ctx.argv[..sub_index],
            &FlagSpec {
                allow_abbreviation: false,
                value_flags: &NERDCTL_ROOT_VALUE_FLAGS,
                known_flags: switches,
            },
        );
        let rejected = global.pflag_rejections(switches);
        if !rejected.is_empty() {
            unrecognized_arguments_boundary(builder, model, &super::DOMAINS, &rejected);
            builder.argument_rejection(model, "nerdctl may reject a global boolean value");
        }
        if global.pflag_informational() {
            return;
        }
        let globals_known = global.unknown_flags.is_empty()
            && global.operands.is_empty()
            && global.dashdash.is_none();
        let sub = ctx.argv.get(sub_index).and_then(Word::as_literal);
        // These subcommands take Docker's options and do what Docker's do:
        // `exec` and `run` start a command in a container, which reads the
        // standard input `-i` attaches.
        match sub.filter(|_| globals_known) {
            Some("system")
                if ctx.argv.get(sub_index + 1).and_then(Word::as_literal) == Some("prune") =>
            {
                builder.declare_coverage(Domain::new("container"), CoverageLevel::Full);
                builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
                emit_container_cleanup(builder, ctx, model, sub_index, sub_index + 1, "system");
            }
            Some(sub @ ("stop" | "kill" | "restart" | "pause")) => {
                builder.declare_coverage(Domain::new("container"), CoverageLevel::Full);
                builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
                model_container_lifecycle(builder, ctx, model, sub_index + 1, sub);
            }
            Some(sub @ ("exec" | "run")) => {
                builder.declare_coverage(Domain::new("container"), CoverageLevel::Full);
                builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
                // The global options are persistent: nerdctl also takes them
                // among the subcommand's own (`nerdctl exec --namespace
                // k8s.io -i box sh`), where Docker's reading does not know
                // them. They are dropped up to the word that names the
                // container or image; later words are the command it runs.
                let spec = if sub == "exec" {
                    &DOCKER_EXEC
                } else {
                    &DOCKER_RUN
                };
                let mut kept: Vec<usize> = (0..=sub_index).collect();
                let mut index = sub_index + 1;
                while let Some(text) = ctx.argv.get(index).and_then(Word::as_literal)
                    && text.starts_with('-')
                    && text != "--"
                {
                    let name = text.split_once('=').map_or(text, |(name, _)| name);
                    let detached = !text.contains('=');
                    if NERDCTL_PERSISTENT_VALUE_FLAGS.contains(&name) {
                        index += 1 + usize::from(detached);
                    } else if NERDCTL_PERSISTENT_SWITCHES.contains(&name)
                        && text
                            .split_once('=')
                            .is_none_or(|(_, value)| parse_go_cli_bool(value).is_some())
                    {
                        index += 1;
                    } else {
                        kept.push(index);
                        if detached && spec.value_flags.contains(&name) {
                            kept.extend((index + 1 < ctx.argv.len()).then_some(index + 1));
                            index += 1;
                        }
                        index += 1;
                    }
                }
                kept.extend(index.min(ctx.argv.len())..ctx.argv.len());
                let argv: Vec<Word> = kept.iter().map(|&index| ctx.argv[index].clone()).collect();
                let provenance: Vec<Vec<ProvenanceRef>> = kept
                    .iter()
                    .map(|&index| ctx.argv_provenance_at(builder, index))
                    .collect();
                let ctx = InvocationCtx {
                    argv: &argv,
                    argv_provenance: Some(&provenance),
                    cwd_resource: ctx.cwd_resource.clone(),
                    model_stack: ctx.model_stack.clone(),
                    ..*ctx
                };
                // nerdctl talks only to a containerd socket on this machine.
                let transport = DaemonTransport::Local;
                if sub == "exec" {
                    model_container_exec(builder, &ctx, model, sub_index + 1, false, transport);
                } else {
                    model_container_run(
                        builder,
                        &ctx,
                        model,
                        sub_index + 1,
                        ContainerRunMode::Run,
                        transport,
                    );
                }
            }
            _ => self.owner.apply(builder, ctx, model),
        }
    }
}

/// The global value options nerdctl also takes after the subcommand. The
/// short `-a` and `-H` are left out: `run` has an `-a` of its own.
const NERDCTL_PERSISTENT_VALUE_FLAGS: [&str; 11] = [
    "--address",
    "--host",
    "--namespace",
    "-n",
    "--snapshotter",
    "--storage-driver",
    "--cni-path",
    "--cni-netconfpath",
    "--data-root",
    "--cgroup-manager",
    "--hosts-dir",
];
const NERDCTL_ROOT_VALUE_FLAGS: [&str; 13] = [
    "--address",
    "-a",
    "--host",
    "-H",
    "--namespace",
    "-n",
    "--snapshotter",
    "--storage-driver",
    "--cni-path",
    "--cni-netconfpath",
    "--data-root",
    "--cgroup-manager",
    "--hosts-dir",
];
const NERDCTL_PERSISTENT_SWITCHES: &[&str] = &[
    "--debug",
    "--debug-full",
    "--insecure-registry",
    "--experimental",
];
