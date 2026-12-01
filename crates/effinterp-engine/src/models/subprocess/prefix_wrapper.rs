use super::shell_invocation::nest_inline_shell;
use super::sudo_target_path::{nest_privileged_target_with_path, nest_sudo_target};
use super::{WRAP_DOMAINS, nest_wrapped_command};
use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, inner_start, scan_leading_options};
use crate::models::common::unrecognized_arguments_boundary;
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;
use effinterp_proto::ProvenanceRef;

const SECURE_PATH_WRAPPERS: [&str; 2] = ["sudo/sudo@v0", "openbsd/doas@v0"];

/// A prefix wrapper that strips its own flags (and optionally leading
/// operands such as `timeout`'s duration), then runs the remaining argv.
#[derive(Clone, Copy)]
pub(crate) struct PrefixWrapper {
    pub(crate) id: &'static str,
    pub(crate) names: &'static [&'static str],
    pub(crate) value_flags: &'static [&'static str],
    pub(crate) boolean_flags: &'static [&'static str],
    pub(crate) allow_assignments: bool,
    pub(crate) leading_operands: PrefixWrapperLeadingOperands,
}

#[derive(Clone, Copy)]
pub(crate) enum PrefixWrapperLeadingOperands {
    Count(usize),
    /// A positional user is omitted when -u/--user supplies it.
    User,
    /// Only -c/--command supplies executable source; other operands name the user.
    ShellOnly,
}

impl CommandModel for PrefixWrapper {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        self.id
    }

    fn command_names(&self) -> &'static [&'static str] {
        self.names
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        if self.id.starts_with("apple/")
            && ctx.os_dialect(builder) != effinterp_proto::OsDialect::Macos
        {
            return;
        }
        if let PrefixWrapperLeadingOperands::Count(leading) = self.leading_operands {
            let gnu = (self.id.starts_with("coreutils/")
                || matches!(self.id, "util-linux/timeout@v0" | "util-linux/setsid@v0"))
                && ctx.utility_dialect(builder) != effinterp_proto::OsDialect::Macos;
            let (start, mut unknown) = if gnu || self.id == "apple/caffeinate@v1" {
                let mut known_flags = Vec::new();
                if gnu {
                    known_flags.extend(["--help", "--version"]);
                }
                known_flags.extend_from_slice(self.boolean_flags);
                let scanned = scan_leading_options(
                    ctx.argv,
                    &FlagSpec {
                        value_flags: self.value_flags,
                        known_flags: &known_flags,
                        allow_abbreviation: gnu,
                    },
                );
                let start = scanned
                    .operands
                    .first()
                    .map_or(ctx.argv.len(), |(index, _)| *index as usize);
                if scanned.informational(ctx.argv)
                    || self.id == "util-linux/setsid@v0" && scanned.has(&["-h", "-V"])
                {
                    return;
                }
                (start, scanned.unknown_flags)
            } else {
                inner_start(ctx.argv, 1, self.value_flags, self.allow_assignments)
            };
            unknown.retain(|(_, flag)| !self.boolean_flags.contains(&flag.as_str()));
            // `sudo -l CMD` only reports whether CMD is permitted, printing
            // its path and arguments; nothing it names runs.
            if self.id == "sudo/sudo@v0"
                && unknown.iter().any(|(_, flag)| {
                    flag == "--list" || !flag.starts_with("--") && flag.contains('l')
                })
            {
                unknown.retain(|(_, flag)| {
                    flag != "--list" && (flag.starts_with("--") || !flag.contains('l'))
                });
                unrecognized_arguments_boundary(builder, model_node, &WRAP_DOMAINS, &unknown);
                return;
            }
            unrecognized_arguments_boundary(builder, model_node, &WRAP_DOMAINS, &unknown);
            // `sudo -S` reads its password from stdin, so the command gets
            // only what remains of it after a prompt it may or may not show.
            let password_stdin = self.id == "sudo/sudo@v0"
                && unknown.iter().any(|(_, flag)| {
                    flag == "--stdin" || !flag.starts_with("--") && flag.contains('S')
                });
            let stdin_withheld;
            let ctx = if password_stdin {
                stdin_withheld = InvocationCtx {
                    argv: ctx.argv,
                    stdin: None,
                    argv_provenance: ctx.argv_provenance,
                    cwd: ctx.cwd,
                    cwd_resource: ctx.cwd_resource.clone(),
                    runtime_cwd: ctx.runtime_cwd,
                    scope: ctx.scope,
                    cwd_node: ctx.cwd_node,
                    nest: ctx.nest,
                    depth: ctx.depth,
                    model_stack: ctx.model_stack.clone(),
                };
                &stdin_withheld
            } else {
                ctx
            };
            let start = (start + leading).min(ctx.argv.len());
            if self.id == "sudo/sudo@v0"
                && ctx
                    .argv
                    .get(start)
                    .and_then(Word::as_literal)
                    .is_some_and(|name| !name.contains('/'))
            {
                nest_sudo_target(builder, ctx, model_node, start);
            } else if SECURE_PATH_WRAPPERS.contains(&self.id)
                && ctx.environment_value("PATH").is_some()
                && start < ctx.argv.len()
            {
                nest_privileged_target_with_path(builder, ctx, model_node, start, None);
            } else {
                nest_wrapped_command(builder, ctx, model_node, start);
            }
        } else {
            let mut scanned = crate::models::args::scan_literal(
                ctx.argv,
                &crate::models::args::FlagSpec {
                    value_flags: self.value_flags,
                    known_flags: self.boolean_flags,
                    allow_abbreviation: false,
                },
            );
            // Shell-source options admit symbolic attached values even though
            // the other wrapper options require a wholly literal spelling.
            for (index, word) in ctx.argv.iter().enumerate().skip(1) {
                if word.as_literal().is_some()
                    || scanned
                        .flags
                        .iter()
                        .any(|flag| flag.value_index == Some(index as u32))
                    || scanned.dashdash.is_some_and(|dd| index > dd as usize)
                    || !["-c", "--command=", "--session-command="]
                        .iter()
                        .any(|prefix| word.literal_prefix().starts_with(prefix))
                {
                    continue;
                }
                let parsed = crate::models::args::scan(
                    &ctx.argv[index - 1..index + 1],
                    &crate::models::args::FlagSpec {
                        value_flags: &["-c", "--command", "--session-command"],
                        known_flags: &[],
                        allow_abbreviation: false,
                    },
                );
                for mut flag in parsed.flags {
                    flag.index = index as u32;
                    flag.value_index = Some(index as u32);
                    scanned.flags.push(flag);
                }
                scanned
                    .operands
                    .retain(|(operand, _)| *operand != index as u32);
            }
            scanned.flags.sort_by_key(|flag| flag.index);
            for (index, name) in &mut scanned.unknown_flags {
                *name = ctx.argv[*index as usize].render_raw();
            }
            let unsupported_users = scanned
                .flags
                .iter()
                .filter(|flag| flag.name == "-u" && flag.value_index == Some(flag.index))
                .map(|flag| (flag.index, ctx.argv[flag.index as usize].render_raw()))
                .collect::<Vec<_>>();
            scanned.flags.retain(|flag| {
                !unsupported_users
                    .iter()
                    .any(|(index, _)| *index == flag.index)
            });
            scanned.unknown_flags.extend(unsupported_users);
            scanned.unknown_flags.sort_by_key(|(index, _)| *index);
            let mut start = ctx.argv.len();
            if matches!(self.leading_operands, PrefixWrapperLeadingOperands::User) {
                let first_operand = scanned
                    .operands
                    .iter()
                    .find(|(_, word)| word.as_literal() != Some("-"))
                    .map_or(ctx.argv.len(), |(index, _)| *index as usize);
                let leading = usize::from(!scanned.flags.iter().any(|flag| {
                    ["-u", "--user"].contains(&flag.name) && (flag.index as usize) < first_operand
                }));
                start = scanned
                    .operands
                    .iter()
                    .filter(|(_, word)| word.as_literal() != Some("-"))
                    .nth(leading)
                    .map_or(start, |(index, _)| *index as usize);
                if let Some(separator) = scanned.dashdash {
                    start = start.min(separator as usize + 1);
                }
            }
            let source = scanned.flags.iter().find(|flag| {
                ["-c", "--command", "--session-command"].contains(&flag.name)
                    && (flag.index as usize) < start
                    && flag.value.is_some()
            });
            let end = source.map_or(start, |flag| flag.index as usize);
            let unknown = scanned
                .unknown_flags
                .iter()
                .filter(|(index, _)| (*index as usize) < end)
                .cloned()
                .collect::<Vec<_>>();
            unrecognized_arguments_boundary(builder, model_node, &WRAP_DOMAINS, &unknown);
            if let Some(source) = source {
                nest_inline_shell(
                    builder,
                    ctx,
                    model_node,
                    source.value_index.unwrap() as usize,
                    source.value.as_ref(),
                );
            } else {
                nest_wrapped_command(builder, ctx, model_node, start);
            }
        }
    }
}
