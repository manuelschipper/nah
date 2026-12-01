//! Model registration for shell invocations, environment and prefix wrappers,
//! chroot, xargs, and SSH. The model modules select the nested command or
//! source. The shared wrapper dispatch preserves argv provenance and stdin.

pub(super) mod arch;
mod chroot;
mod env;
pub(super) mod environment_disclosure;
pub(super) mod parallel;
pub(super) mod prefix_wrapper;
mod rustup;
pub(super) mod shell_invocation;
pub(super) mod ssh;
pub(super) mod sudo_target_path;
pub(super) mod xargs;

use self::chroot::Chroot;
use self::env::Env;
use self::environment_disclosure::Printenv;
use self::prefix_wrapper::{PrefixWrapper, PrefixWrapperLeadingOperands};
use self::rustup::Rustup;
use self::shell_invocation::ShellInvocation;
use self::ssh::Ssh;
use self::xargs::Xargs;
use crate::builder::PlanBuilder;
use crate::models::CommandModel;
use crate::models::InvocationCtx;
use crate::models::common::arg_node;
use effinterp_proto::{CoverageLevel, Domain, ProvenanceRef};

/// Register launch models in the order used by the built-in model registry.
pub(super) fn subprocess_models() -> Vec<Box<dyn CommandModel>> {
    let mut models: Vec<Box<dyn CommandModel>> =
        vec![Box::new(ShellInvocation), Box::new(Env), Box::new(Printenv)];
    models.extend(
        PREFIX_WRAPPERS
            .iter()
            .map(|wrapper| Box::new(*wrapper) as Box<dyn CommandModel>),
    );
    models.extend([
        Box::new(Rustup) as Box<dyn CommandModel>,
        Box::new(Chroot),
        Box::new(Xargs),
        Box::new(Ssh),
    ]);
    models
}

/// Grammar shared by the command models and find's restricted prefix scan.
static PREFIX_WRAPPERS: &[PrefixWrapper] = &[
    PrefixWrapper {
        id: "sudo/sudo@v0",
        names: &["sudo"],
        value_flags: &[
            "-u", "--user", "-g", "--group", "-p", "--prompt", "-C", "-R", "-T",
        ],
        // Options that leave what the command does unchanged: whether
        // sudo may prompt, how it authenticates, which caller
        // environment and groups the command keeps. `-S` stays out: the
        // model reads it as taking the command's stdin.
        boolean_flags: &[
            "-A",
            "--askpass",
            "-E",
            "--preserve-env",
            "-k",
            "--reset-timestamp",
            "-n",
            "--non-interactive",
            "-P",
            "--preserve-groups",
        ],
        allow_assignments: true,
        leading_operands: PrefixWrapperLeadingOperands::Count(0),
    },
    PrefixWrapper {
        id: "openbsd/doas@v0",
        names: &["doas"],
        value_flags: &["-u", "-C"],
        boolean_flags: &[],
        allow_assignments: false,
        leading_operands: PrefixWrapperLeadingOperands::Count(0),
    },
    PrefixWrapper {
        id: "coreutils/nohup@v0",
        names: &["nohup"],
        value_flags: &[],
        boolean_flags: &[],
        allow_assignments: false,
        leading_operands: PrefixWrapperLeadingOperands::Count(0),
    },
    PrefixWrapper {
        id: "util-linux/setsid@v0",
        names: &["setsid"],
        value_flags: &[],
        boolean_flags: &["-c", "--ctty", "-f", "--fork", "-w", "--wait"],
        allow_assignments: false,
        leading_operands: PrefixWrapperLeadingOperands::Count(0),
    },
    PrefixWrapper {
        id: "coreutils/nice@v0",
        names: &["nice"],
        value_flags: &["-n", "--adjustment"],
        boolean_flags: &[],
        allow_assignments: false,
        leading_operands: PrefixWrapperLeadingOperands::Count(0),
    },
    PrefixWrapper {
        id: "coreutils/stdbuf@v0",
        names: &["stdbuf"],
        value_flags: &["-i", "-o", "-e"],
        boolean_flags: &[],
        allow_assignments: false,
        leading_operands: PrefixWrapperLeadingOperands::Count(0),
    },
    PrefixWrapper {
        id: "util-linux/timeout@v0",
        names: &["timeout"],
        value_flags: &["-s", "--signal", "-k", "--kill-after"],
        boolean_flags: &[
            "-f",
            "--foreground",
            "-p",
            "--preserve-status",
            "-v",
            "--verbose",
        ],
        allow_assignments: false,
        // timeout DURATION command...
        leading_operands: PrefixWrapperLeadingOperands::Count(1),
    },
    PrefixWrapper {
        id: "apple/caffeinate@v1",
        names: &["caffeinate"],
        value_flags: &["-t", "-w"],
        boolean_flags: &["-d", "-i", "-m", "-s", "-u"],
        allow_assignments: false,
        leading_operands: PrefixWrapperLeadingOperands::Count(0),
    },
    PrefixWrapper {
        id: "moreutils/chronic@v1",
        names: &["chronic"],
        value_flags: &[],
        boolean_flags: &["-e", "-v", "-ev", "-ve"],
        allow_assignments: false,
        leading_operands: PrefixWrapperLeadingOperands::Count(0),
    },
];

pub(super) fn prefix_wrapper(name: &str) -> Option<&'static PrefixWrapper> {
    PREFIX_WRAPPERS
        .iter()
        .find(|wrapper| wrapper.names.contains(&name))
}

/// Domains a process wrapper may indirectly affect via the command it runs.
pub(crate) const WRAP_DOMAINS: [&str; 4] = ["environment", "filesystem", "network", "process"];

/// Nest the argv slice starting at `start` as the wrapped command.
pub(crate) fn nest_wrapped_command(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    start: usize,
) {
    let rest = &ctx.argv[start.min(ctx.argv.len())..];
    if rest.is_empty() {
        // No command to run (e.g. `env` printing the environment).
        builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
        return;
    }
    let arg = arg_node(builder, ctx, start as u32);
    let argv_provenance = ctx.argv_provenance_range(builder, start..ctx.argv.len());
    ctx.nest_exec(
        builder,
        rest,
        ctx.cwd,
        Some(argv_provenance.as_slice()),
        &[model_node, arg],
    );
}
