//! An explicit pass entry read is exact only when filesystem evidence rules out a directory listing.

use super::CREDENTIAL_READ;
use super::credential_effects::{
    credential_unmodeled_subcommand, emit_credential_metadata_read, emit_store_effects,
    mark_explicit_credential_value_read,
};
use super::credential_read_output::credential_read_output_bindings;
use super::credential_resource::named_credential_resource;
use crate::builder::PlanBuilder;
use crate::models::common::{Attrs, fs_full_no_spawn, unrecognized_arguments_boundary};
use crate::models::{CommandModel, InvocationCtx, ModelCausalBinding};
use crate::word::Word;
use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain, ProvenanceRef,
    ResourceExpr, ResourceIdentity,
};

// pass's own commands; any other first word runs a system extension of that
// name when one is installed (whatever PASSWORD_STORE_ENABLE_EXTENSIONS says),
// or else is shown as an entry.
const PASS_COMMANDS: &[&str] = &[
    "init", "help", "version", "show", "ls", "list", "find", "search", "grep", "insert", "add",
    "edit", "generate", "delete", "rm", "remove", "rename", "mv", "copy", "cp", "git",
];

/// A variable's value as this invocation sees it: `Some(Some(text))` when
/// known, `Some(None)` when known to be unset, and `None` when unobserved.
fn observed_env(ctx: &InvocationCtx, name: &str) -> Option<Option<String>> {
    match ctx.environment_value(name) {
        Some(ResourceExpr::Literal { value }) => Some(Some(value)),
        Some(_) => None,
        None => ctx
            .nest
            .current_environment_unsets()
            .contains(name)
            .then_some(None),
    }
}

pub(super) struct Pass;
impl CommandModel for Pass {
    fn domains(&self) -> &'static [&'static str] {
        &["credential", "filesystem", "process"]
    }
    fn id(&self) -> &'static str {
        "credential/pass@v0"
    }
    fn command_names(&self) -> &'static [&'static str] {
        &["pass"]
    }
    fn causal_bindings(&self, _: &[Word]) -> Vec<ModelCausalBinding> {
        credential_read_output_bindings(false)
    }
    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
        fs_full_no_spawn(builder);
        let mut options = true;
        let mut unknown = Vec::new();
        let mut argv = Vec::new();
        for (index, word) in ctx.argv.iter().enumerate().skip(1) {
            let text = word.as_literal().unwrap_or_default();
            let name = text.split('=').next().unwrap();
            if text == "--" {
                options = false;
            }
            // getopt also accepts an unambiguous prefix of either display option.
            if options
                && name.starts_with("--")
                && name.len() > 2
                && !["--clip", "--qrcode", "--help", "--version"]
                    .iter()
                    .any(|flag| flag.starts_with(name))
            {
                unknown.push((index as u32, name.to_string()));
            } else {
                argv.push(word);
            }
        }
        let first = argv.first().map(|word| word.as_literal());
        if matches!(
            first,
            Some(Some("help" | "--help" | "version" | "--version"))
        ) {
            return;
        }
        // `pass NAME` shows NAME unless an installed extension of that name
        // runs instead, which the engine cannot observe.
        let bare = matches!(first, Some(Some(word)) if !word.starts_with('-') && !PASS_COMMANDS.contains(&word))
            && unknown.is_empty();
        // `ls` and `list` are `show` under other names.
        let shown = if bare {
            argv.as_slice()
        } else if matches!(first, Some(Some("show" | "ls" | "list"))) {
            &argv[1..]
        } else if first.is_none() {
            &[]
        } else {
            credential_unmodeled_subcommand(builder, node);
            return;
        };
        if !unknown.is_empty() {
            unrecognized_arguments_boundary(builder, node, self.domains(), &unknown);
            builder.argument_rejection(node, "pass may reject these options");
        }
        // Options (`--clip`, `--qrcode`) send the entry elsewhere, and no name
        // prints the store's tree, which holds entry names and no value.
        let name = match shown {
            [name] if !name.literal_prefix().starts_with('-') => *name,
            [] => {
                emit_credential_metadata_read(builder, ctx, node, Some(0..=1), &[], &[], false);
                return;
            }
            _ => {
                credential_unmodeled_subcommand(builder, node);
                return;
            }
        };
        let mut unobserved = Vec::new();
        let mut env = |name: &str| {
            let value = observed_env(ctx, name);
            if value.is_none() {
                unobserved.push(ResourceExpr::Concrete {
                    identity: ResourceIdentity::EnvironmentVariable { name: name.into() },
                });
            }
            value
        };
        // The store is PASSWORD_STORE_DIR, or ~/.password-store when it is
        // unset or empty. A bare name is never exact, so it needs no store.
        let store = if bare {
            None
        } else {
            match env("PASSWORD_STORE_DIR") {
                Some(Some(dir)) if !dir.is_empty() => Some(dir),
                Some(_) => match env("HOME") {
                    Some(Some(home)) => Some(crate::paths::join_cwd(&home, ".password-store")),
                    _ => None,
                },
                None => None,
            }
        };
        // `show` prints the tree instead when the name is a directory of the
        // store and not also an entry, so only an observed non-directory
        // proves a value read. pass strips one trailing slash and rejects `..`.
        let entry = name.as_literal().filter(|text| {
            !text.is_empty()
                && !text.starts_with('/')
                && !text.ends_with('/')
                && !text.split('/').any(|part| part == "..")
        });
        let listing_ruled_out = match (&store, entry) {
            (Some(store), Some(entry)) if store.starts_with('/') => {
                crate::models::find::find_observe(
                    builder,
                    &crate::paths::join_cwd(store, entry),
                    node,
                )
                .is_some_and(|fact| {
                    let kind = if fact.kind == effinterp_proto::PathKind::Symlink {
                        fact.followed
                            .known()
                            .and_then(|target| target.kind.known().copied())
                    } else {
                        Some(fact.kind)
                    };
                    kind.is_some_and(|kind| kind != effinterp_proto::PathKind::Directory)
                })
            }
            _ => false,
        };
        let exact = listing_ruled_out;
        if !exact {
            let observed = unobserved.is_empty();
            builder.boundary_with_coverage(
                Boundary {
                    reason: BoundaryReason::ENVIRONMENT_CONFIGURATION,
                    class: BoundaryClass::Unresolved,
                    scope: BoundaryScope::Invocation,
                    affected_resource: (!observed).then_some(ResourceExpr::Union {
                        alternatives: unobserved,
                    }),
                    callee: None,
                    domains: std::iter::once("credential")
                        .chain((!observed).then_some("environment"))
                        .map(Domain::new)
                        .collect(),
                    provenance: vec![node],
                    limit: None,
                    detail: Some(
                        "pass runs an installed extension for a bare name, and prints the store's tree for a directory; neither was ruled out"
                            .into(),
                    ),
                },
                CoverageLevel::Partial,
            );
        }
        let mut attrs = Attrs::new();
        mark_explicit_credential_value_read(&mut attrs);
        emit_store_effects(
            builder,
            ctx,
            node,
            CREDENTIAL_READ,
            vec![named_credential_resource("pass", None, Some(name))],
            attrs,
            exact,
            false,
        );
    }
}
