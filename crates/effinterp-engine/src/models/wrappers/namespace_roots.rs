use effinterp_proto::{
    CoverageLevel, Domain, ExecutionEdgeKind, ExecutionRealm, ProvenanceRef, ResourceExpr,
    ResourceIdentity,
};

use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, scan};
use crate::models::common::{arg_node, unrecognized_arguments_boundary};
use crate::models::subprocess::{WRAP_DOMAINS, nest_wrapped_command};
use crate::models::{CommandModel, InvocationCtx};
use crate::nest::{Transition, word_resource};
use crate::word::Word;

/// nsenter models a chroot realm for a host launch when the mount namespace or root changes.
pub(super) struct Nsenter;

impl CommandModel for Nsenter {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "util-linux/nsenter@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["nsenter"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        const VALUES: &[&str] = &["-t", "--target", "-S", "--setuid", "-G", "--setgid"];
        const OPTIONAL: &[&str] = &[
            "-a", "--all", "-m", "--mount", "-u", "--uts", "-i", "--ipc", "-n", "--net", "-p",
            "--pid", "-C", "--cgroup", "-U", "--user", "-T", "--time", "-r", "--root", "-w",
            "--wd",
        ];
        const BOOLEAN: &[&str] = &[
            "-F",
            "--no-fork",
            "-Z",
            "--follow-context",
            "--preserve-credentials",
            "-h",
            "-V",
        ];
        let mut changes_root = false;
        let mut root = None;
        let mut cwd = None;
        let mut unknown = Vec::new();
        let mut i = 1;
        let start;
        loop {
            if i >= ctx.argv.len() {
                start = i;
                break;
            }
            if ctx.argv[i].as_literal() == Some("--") {
                start = i + 1;
                break;
            }
            if let Some((option, value)) = ctx.argv[i].split_assignment()
                && OPTIONAL.contains(&option)
            {
                if matches!(option, "-m" | "--mount" | "-a" | "--all" | "-r" | "--root") {
                    changes_root = true;
                }
                if matches!(option, "-r" | "--root") {
                    root = Some(value);
                } else if matches!(option, "-w" | "--wd") {
                    cwd = Some(value);
                }
                i += 1;
                continue;
            }
            match ctx.argv[i].as_literal() {
                Some(flag) if VALUES.contains(&flag) => i += 2,
                Some(flag)
                    if scan(
                        &[Word::literal(""), Word::literal(flag)],
                        &FlagSpec {
                            value_flags: VALUES,
                            known_flags: &[],
                            allow_abbreviation: false,
                        },
                    )
                    .flags
                    .iter()
                    .any(|flag| flag.value_index == Some(flag.index)) =>
                {
                    i += 1
                }
                Some(flag) if OPTIONAL.contains(&flag) => {
                    if matches!(flag, "-m" | "--mount" | "-a" | "--all" | "-r" | "--root") {
                        changes_root = true;
                    }
                    i += 1;
                }
                Some(flag) if BOOLEAN.contains(&flag) => i += 1,
                Some(flag) if flag.starts_with('-') => {
                    unknown.push((i as u32, flag.to_string()));
                    i += 1;
                }
                _ => {
                    start = i;
                    break;
                }
            }
        }
        unrecognized_arguments_boundary(builder, model_node, &WRAP_DOMAINS, &unknown);
        let rest = &ctx.argv[start.min(ctx.argv.len())..];
        if rest.is_empty() {
            builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
            return;
        }
        if changes_root && builder.is_host_realm() {
            let host_root = root.as_ref().and_then(|root| word_fs_path(ctx, root));
            let arg = arg_node(builder, ctx, start as u32);
            let argv_provenance = ctx.argv_provenance_range(builder, start..ctx.argv.len());
            {
                let words: &[Word] = rest;
                ctx.nest.nest(
                    builder,
                    Transition::exec(words.iter().map(word_resource).collect(), words.to_vec())
                        .exec_cwd(cwd.as_ref().and_then(Word::as_literal))
                        .stdin(ctx.stdin)
                        .runtime_cwd(ctx.nest.current_runtime_cwd().as_deref())
                        .argv_provenance(Some(argv_provenance.as_slice()))
                        .kind(ExecutionEdgeKind::ContainerRealm)
                        .realm(ExecutionRealm::Chroot { host_root }),
                    &[model_node, arg],
                    ctx.depth,
                )
            };
        } else {
            nest_wrapped_command(builder, ctx, model_node, start);
        }
    }
}

/// unshare needs an explicit root on a host launch to mark a chroot realm.
pub(super) struct Unshare;

impl CommandModel for Unshare {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "util-linux/unshare@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["unshare"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        const VALUES: &[&str] = &[
            "--map-user",
            "--map-group",
            "--map-users",
            "--map-groups",
            "--propagation",
            "--setgroups",
            "-S",
            "--setuid",
            "-G",
            "--setgid",
            "--monotonic",
            "--boottime",
            "-R",
            "--root",
            "-w",
            "--wd",
        ];
        const OPTIONAL: &[&str] = &[
            "--kill-child",
            "--mount-proc",
            "-m",
            "-u",
            "-i",
            "-n",
            "-p",
            "-U",
            "-C",
            "-T",
        ];
        const BOOLEAN: &[&str] = &[
            "--map-auto",
            "-f",
            "--fork",
            "-r",
            "--map-root-user",
            "-c",
            "--map-current-user",
            "--keep-caps",
            "-h",
            "-V",
        ];
        let mut root = None;
        let mut cwd = None;
        let mut unknown = Vec::new();
        let mut i = 1;
        let start;
        loop {
            if i >= ctx.argv.len() {
                start = i;
                break;
            }
            if ctx.argv[i].as_literal() == Some("--") {
                start = i + 1;
                break;
            }
            if let Some((option, value)) = ctx.argv[i].split_assignment() {
                if VALUES.contains(&option) {
                    if matches!(option, "-R" | "--root") {
                        root = Some(value);
                    } else if matches!(option, "-w" | "--wd") {
                        cwd = Some((i, value));
                    }
                    i += 1;
                    continue;
                }
                if OPTIONAL.contains(&option) {
                    i += 1;
                    continue;
                }
            }
            match ctx.argv[i].as_literal() {
                Some(flag) if VALUES.contains(&flag) => {
                    if let Some(value) = ctx.argv.get(i + 1) {
                        if matches!(flag, "-R" | "--root") {
                            root = Some(value.clone());
                        }
                        if matches!(flag, "-w" | "--wd") {
                            cwd = Some((i + 1, value.clone()));
                        }
                    }
                    i += 2;
                }
                Some(flag) if OPTIONAL.contains(&flag) || BOOLEAN.contains(&flag) => i += 1,
                Some(flag) if flag.starts_with('-') => {
                    unknown.push((i as u32, flag.to_string()));
                    i += 1;
                }
                _ => {
                    start = i;
                    break;
                }
            }
        }
        unrecognized_arguments_boundary(builder, model_node, &WRAP_DOMAINS, &unknown);
        let rest = &ctx.argv[start.min(ctx.argv.len())..];
        if rest.is_empty() {
            builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
            return;
        }
        if let Some(root) = root.as_ref().filter(|_| builder.is_host_realm()) {
            let host_root = word_fs_path(ctx, root);
            let arg = arg_node(builder, ctx, start as u32);
            let argv_provenance = ctx.argv_provenance_range(builder, start..ctx.argv.len());
            {
                let words: &[Word] = rest;
                ctx.nest.nest(
                    builder,
                    Transition::exec(words.iter().map(word_resource).collect(), words.to_vec())
                        .exec_cwd(
                            cwd.as_ref()
                                .and_then(|(_, word)| word.as_literal())
                                .or(Some("/")),
                        )
                        .stdin(ctx.stdin)
                        .runtime_cwd(ctx.nest.current_runtime_cwd().as_deref())
                        .argv_provenance(Some(argv_provenance.as_slice()))
                        .kind(ExecutionEdgeKind::ContainerRealm)
                        .realm(ExecutionRealm::Chroot { host_root }),
                    &[model_node, arg],
                    ctx.depth,
                )
            };
        } else if let Some((cwd_index, cwd)) = cwd {
            let arg = arg_node(builder, ctx, start as u32);
            let argv_provenance = ctx.argv_provenance_range(builder, start..ctx.argv.len());
            {
                let cwd: Option<(u32, &Word)> = Some((cwd_index as u32, &cwd));
                let (cwd, cwd_resource, runtime_cwd, cwd_node) = ctx.command_cwd(builder, cwd);
                {
                    let words: &[Word] = rest;
                    ctx.nest.nest(
                        builder,
                        Transition::exec(words.iter().map(word_resource).collect(), words.to_vec())
                            .exec_cwd(cwd.as_deref())
                            .cwd(cwd_resource, cwd_node)
                            .stdin(ctx.stdin)
                            .runtime_cwd(runtime_cwd.as_deref())
                            .argv_provenance(Some(argv_provenance.as_slice()))
                            .kind(ExecutionEdgeKind::ToolModel),
                        &[model_node, arg],
                        ctx.depth,
                    )
                };
            };
        } else {
            nest_wrapped_command(builder, ctx, model_node, start);
        }
    }
}

fn word_fs_path(ctx: &InvocationCtx, word: &Word) -> Option<String> {
    match ctx.resolve_fs_word(word) {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => Some(path),
        _ => None,
    }
}
