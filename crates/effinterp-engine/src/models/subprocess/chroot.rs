use super::{WRAP_DOMAINS, nest_wrapped_command};
use crate::builder::PlanBuilder;
use crate::models::common::{arg_node, operand_effect, unrecognized_arguments_boundary};
use crate::models::{CommandModel, InvocationCtx};
use crate::nest::{Transition, word_resource};
use crate::word::Word;
use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain,
    ExecutionEdgeKind, ExecutionRealm, ProvenanceRef, ResourceExpr, ResourceIdentity,
};

/// `chroot NEWROOT [command]`: commands entered from the host run in a
/// distinct filesystem realm rooted at NEWROOT.
pub(super) struct Chroot;

impl CommandModel for Chroot {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "coreutils/chroot@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["chroot"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let gnu = ctx.utility_dialect(builder) != effinterp_proto::OsDialect::Macos;
        let (start, skip_chdir, unknown) = chroot_command_start(ctx.argv, gnu);
        unrecognized_arguments_boundary(builder, model_node, &WRAP_DOMAINS, &unknown);
        let Some(newroot) = ctx.argv.get(start) else {
            return;
        };
        operand_effect(
            builder,
            ctx,
            model_node,
            start as u32,
            newroot,
            "filesystem.read",
            Default::default(),
        );
        let command_start = start + 1;
        let rest = &ctx.argv[command_start.min(ctx.argv.len())..];
        if rest.is_empty() {
            builder.declare_coverage(Domain::new("filesystem"), CoverageLevel::Full);
            return;
        }
        if builder.is_host_realm() {
            let host_root = match ctx.resolve_fs_word(newroot) {
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } => Some(path),
                _ => None,
            };
            let arg = arg_node(builder, ctx, command_start as u32);
            let argv_provenance = ctx.argv_provenance_range(builder, command_start..ctx.argv.len());
            {
                let words: &[Word] = rest;
                ctx.nest.nest(
                    builder,
                    Transition::exec(words.iter().map(word_resource).collect(), words.to_vec())
                        .exec_cwd((!skip_chdir).then_some("/"))
                        .stdin(ctx.stdin)
                        .runtime_cwd(ctx.nest.current_runtime_cwd().as_deref())
                        .argv_provenance(Some(argv_provenance.as_slice()))
                        .kind(ExecutionEdgeKind::ContainerRealm)
                        .realm(ExecutionRealm::Chroot { host_root }),
                    &[model_node, arg],
                    ctx.depth,
                )
            };
            return;
        }
        builder.boundary(Boundary {
            reason: BoundaryReason::CHROOT_REROOTS_FILESYSTEM,
            class: BoundaryClass::Unresolved,
            scope: BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: vec![Domain::new("filesystem")],
            provenance: vec![model_node],
            limit: None,
            detail: Some("paths in the command resolve against NEWROOT".to_string()),
        });
        nest_wrapped_command(builder, ctx, model_node, command_start);
    }
}

fn chroot_command_start(argv: &[Word], gnu: bool) -> (usize, bool, Vec<(u32, String)>) {
    let mut i = 1;
    let mut skip_chdir = false;
    let mut unknown = Vec::new();
    while i < argv.len() {
        let raw = argv[i].as_literal();
        let prefix = raw.filter(|_| gnu).map(|word| {
            crate::models::args::canonical_long_option(
                word,
                &[
                    "--groups",
                    "--help",
                    "--skip-chdir",
                    "--userspec",
                    "--version",
                ],
            )
        });
        match prefix.as_deref().or(raw) {
            Some("--help" | "--version") if gnu => return (argv.len(), false, Vec::new()),
            Some("--") => {
                i += 1;
                break;
            }
            Some("--skip-chdir") => {
                skip_chdir = true;
                i += 1;
            }
            Some("--userspec" | "--groups") => i += 2,
            Some(flag) if flag.starts_with("--userspec=") || flag.starts_with("--groups=") => {
                i += 1;
            }
            Some(flag) if flag.starts_with('-') => {
                unknown.push((i as u32, flag.to_string()));
                i += 1;
            }
            _ => break,
        }
    }
    (i.min(argv.len()), skip_chdir, unknown)
}
