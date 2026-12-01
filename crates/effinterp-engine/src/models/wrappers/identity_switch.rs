use effinterp_proto::{CoverageLevel, Domain, ExecutionEdgeKind, ProvenanceRef};

use crate::builder::PlanBuilder;
use crate::models::common::{arg_node, unrecognized_arguments_boundary};
use crate::models::subprocess::prefix_wrapper::{PrefixWrapper, PrefixWrapperLeadingOperands};
use crate::models::subprocess::shell_invocation::nest_inline_shell;
use crate::models::subprocess::{WRAP_DOMAINS, nest_wrapped_command};
use crate::models::{CommandModel, InvocationCtx};
use crate::nest::{Transition, word_resource};
use crate::word::{Word, WordPart};

/// su takes executable source from a command option and treats positional words as login operands.
pub(super) const SU_MODEL: PrefixWrapper = PrefixWrapper {
    id: "util-linux/su@v0",
    names: &["su"],
    value_flags: SU_VALUE_FLAGS,
    boolean_flags: SU_BOOLEAN_FLAGS,
    allow_assignments: false,
    leading_operands: PrefixWrapperLeadingOperands::ShellOnly,
};

/// runuser skips the username operand unless a user option already supplied it.
pub(super) const RUNUSER_MODEL: PrefixWrapper = PrefixWrapper {
    id: "util-linux/runuser@v0",
    names: &["runuser"],
    value_flags: &[
        "-u",
        "--user",
        "-s",
        "--shell",
        "-g",
        "--group",
        "-G",
        "-w",
        "--whitelist-environment",
        "-c",
        "--command",
        "--session-command",
    ],
    boolean_flags: SU_BOOLEAN_FLAGS,
    allow_assignments: false,
    leading_operands: PrefixWrapperLeadingOperands::User,
};

const SU_VALUE_FLAGS: &[&str] = &[
    "-c",
    "--command",
    "--session-command",
    "-s",
    "--shell",
    "-g",
    "--group",
    "-G",
    "-w",
    "--whitelist-environment",
];
const SU_BOOLEAN_FLAGS: &[&str] = &[
    "-",
    "-l",
    "--login",
    "-m",
    "-p",
    "--preserve-environment",
    "-P",
    "--pty",
    "-f",
    "--fast",
];

/// `pkexec [--user USER] PROGRAM [ARGUMENTS]` runs PROGRAM as USER, root by
/// default, in that user's home directory unless `--keep-cwd` keeps the
/// caller's.
pub(super) struct Pkexec;

impl CommandModel for Pkexec {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "polkit/pkexec@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["pkexec"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let mut start = 1;
        let mut keep_cwd = false;
        let mut named_user = false;
        // The first word outside pkexec's exact option set is the program,
        // even when it begins with a dash.
        while let Some(option) = ctx.argv.get(start).and_then(Word::as_literal) {
            match option {
                "--help" | "--version" => return,
                "--disable-internal-agent" => {}
                "--keep-cwd" => keep_cwd = true,
                "--user" | "-u" => {
                    if named_user || ctx.argv.get(start + 1).is_none() {
                        builder.argument_rejection(model_node, "pkexec needs one user value");
                        return;
                    }
                    named_user = true;
                    start += 1;
                }
                _ => break,
            }
            start += 1;
        }
        if start == ctx.argv.len() || keep_cwd {
            nest_wrapped_command(builder, ctx, model_node, start);
            return;
        }
        let home = if named_user {
            Word::new(vec![WordPart::Unknown])
        } else {
            Word::literal("/root")
        };
        let rest = &ctx.argv[start..];
        let arg = arg_node(builder, ctx, start as u32);
        let argv_provenance = ctx.argv_provenance_range(builder, start..ctx.argv.len());
        let (cwd, cwd_resource, runtime_cwd, cwd_node) = ctx.command_cwd(builder, Some((0, &home)));
        ctx.nest.nest(
            builder,
            Transition::exec(rest.iter().map(word_resource).collect(), rest.to_vec())
                .exec_cwd(cwd.as_deref())
                .cwd(cwd_resource, cwd_node)
                .stdin(ctx.stdin)
                .runtime_cwd(runtime_cwd.as_deref())
                .argv_provenance(Some(argv_provenance.as_slice()))
                .kind(ExecutionEdgeKind::ToolModel),
            &[model_node, arg],
            ctx.depth,
        );
    }
}

/// `sg [-|-l] GROUP [[-c] COMMAND]` runs COMMAND through `/bin/sh -c` with GROUP
/// as its group. Without a command it starts the user's shell.
pub(super) struct Sg;

impl CommandModel for Sg {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "shadow/sg@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["sg"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let mut index = 1;
        let mut unknown = Vec::new();
        while let Some(flag) = ctx.argv.get(index).and_then(Word::as_literal) {
            match flag {
                "-" | "-l" => {}
                _ if flag.starts_with('-') => unknown.push((index as u32, flag.to_string())),
                _ => break,
            }
            index += 1;
        }
        unrecognized_arguments_boundary(builder, model_node, &WRAP_DOMAINS, &unknown);
        // The group operand.
        index += 1;
        if ctx.argv.get(index).and_then(Word::as_literal) == Some("-c") {
            index += 1;
        }
        // Shadow's sg passes one word to sh -c. Later words are unused.
        if let Some(command) = ctx.argv.get(index) {
            nest_inline_shell(builder, ctx, model_node, index, Some(command));
        } else {
            builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
        }
    }
}
