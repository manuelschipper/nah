//! 1Password can certify an item lookup without knowing the vault because the lookup searches all visible vaults.

use super::credential_cli_args::{CredentialArgs, parse_go_cli_bool, stated_credential_args};
use super::credential_effects::{
    credential_flag_attr, credential_unmodeled_subcommand, emit_credential_effects,
    emit_credential_metadata_read, mark_credential_delete_recoverable,
};
use super::credential_read_output::credential_read_output_bindings;
use super::credential_resource::{
    credential_resource, credential_store_resource, named_credential_resource,
};
use super::{CREDENTIAL_DELETE, CREDENTIAL_READ, CREDENTIAL_WRITE};
use crate::builder::PlanBuilder;
use crate::models::common::{Attrs, arg_effect, fs_full_no_spawn};
use crate::models::{CommandModel, InvocationCtx, ModelCausalBinding};
use crate::value::unresolved_resource;
use crate::word::Word;
use effinterp_proto::{AttrValue, ProvenanceRef, ResourceExpr};

const OP_VALUE_FLAGS: &[&str] = &["--vault", "--account", "--format", "--out-file", "--fields"];

pub(super) struct OnePassword;
impl CommandModel for OnePassword {
    fn domains(&self) -> &'static [&'static str] {
        &["credential", "network", "process"]
    }

    fn id(&self) -> &'static str {
        "credential/op@v0"
    }
    fn command_names(&self) -> &'static [&'static str] {
        &["op"]
    }
    fn causal_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        let args = CredentialArgs::parse(argv, OP_VALUE_FLAGS);
        credential_read_output_bindings(
            matches!(
                (args.verb(0), args.verb(1)),
                (Some("read"), _) | (Some("document"), Some("get"))
            ) && args.flag("--out-file").is_some(),
        )
    }
    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
        fs_full_no_spawn(builder);
        let args = CredentialArgs::parse(ctx.argv, OP_VALUE_FLAGS);
        let mut attrs = Attrs::new();
        let mut request_exact = false;
        let (operation, target) = match (args.verb(0), args.verb(1)) {
            (Some("read"), _) => {
                let target = args
                    .verb(1)
                    .and_then(|s| s.strip_prefix("op://"))
                    .and_then(|s| s.split_once('/'))
                    .map(|(vault, path)| {
                        credential_resource(
                            "1password",
                            Some(&Word::literal(vault)),
                            Some(&Word::literal(path)),
                        )
                    })
                    .unwrap_or_else(|| unresolved_resource("credential"));
                (CREDENTIAL_READ, target)
            }
            // A document is an item whose payload is a file.
            (Some("item" | "document"), Some(verb @ ("get" | "delete"))) => {
                // Ordinary deletes enter Recently Deleted. `--archive` moves
                // the item to the vault's Archive instead, where it stays
                // intact and can be restored, so it changes the item rather
                // than deleting it.
                let archive = verb == "delete"
                    && op_archive(ctx.argv).is_some_and(|archive| archive == Some(true));
                if archive {
                    credential_flag_attr(&mut attrs, "archive");
                } else if verb == "delete" {
                    mark_credential_delete_recoverable(&mut attrs);
                }
                (
                    if verb == "get" {
                        CREDENTIAL_READ
                    } else if archive {
                        CREDENTIAL_WRITE
                    } else {
                        CREDENTIAL_DELETE
                    },
                    named_credential_resource(
                        "1password",
                        args.flag("--vault"),
                        args.operands.get(2),
                    ),
                )
            }
            (Some("vault"), Some("delete")) => {
                credential_flag_attr(&mut attrs, "destroy");
                (
                    CREDENTIAL_DELETE,
                    credential_store_resource("1password", args.operands.get(2)),
                )
            }
            _ => {
                // Item overviews and vault details carry no field values.
                let words = match (args.verb(0), args.verb(1)) {
                    (Some("item" | "vault"), Some("list")) => Some(2..=2),
                    (Some("vault"), Some("get")) => Some(3..=3),
                    _ => None,
                };
                if !emit_credential_metadata_read(
                    builder,
                    ctx,
                    node,
                    words,
                    &["--vault", "--account", "--format", "--categories", "--tags"],
                    &["--include-archive", "--favorite", "--long"],
                    true,
                ) {
                    credential_unmodeled_subcommand(builder, node);
                }
                return;
            }
        };
        if matches!(args.verb(0), Some("item" | "document")) && args.operands.len() != 3 {
            credential_unmodeled_subcommand(builder, node);
            return;
        }
        let writes_file = matches!(
            (args.verb(0), args.verb(1)),
            (Some("read"), _) | (Some("document"), Some("get"))
        );
        if operation == CREDENTIAL_READ {
            attrs.insert("mode".into(), AttrValue::String("value".into()));
            attrs.insert("workflow".into(), AttrValue::String("ordinary".into()));
            attrs.insert("purpose".into(), AttrValue::String("explicit".into()));
            attrs.insert(
                "selector".into(),
                AttrValue::String(
                    args.verb(0)
                        .map_or("path", |verb| match verb {
                            "read" => "path",
                            other => other,
                        })
                        .into(),
                ),
            );
            let output = if writes_file {
                args.flag("--out-file")
            } else {
                None
            };
            attrs.insert(
                "output".into(),
                AttrValue::String(if output.is_some() { "file" } else { "stdout" }.into()),
            );
            args.attr(&mut attrs, "format", &["--format"]);
            if let Some(output) = output {
                arg_effect(
                    builder,
                    ctx,
                    node,
                    0,
                    "filesystem.write",
                    ctx.resolve_fs_word(output),
                    Attrs::new(),
                );
            }
        }
        // An item name without a vault is looked up in every vault the account
        // can see: the request is still exact, but its target names no vault.
        let (values, booleans): (&[&str], &[&str]) = match (args.verb(0), args.verb(1)) {
            (Some("read"), _) => (&["--account", "--out-file"], &["-n", "--no-newline"]),
            (Some("item"), Some("get")) => (
                &["--vault", "--account", "--format", "--fields"],
                &["--reveal", "--otp"],
            ),
            (Some("item"), Some("delete")) => {
                (&["--vault", "--account", "--format"], &["--archive"])
            }
            (Some("document"), Some("get")) => (&["--vault", "--account", "--out-file"], &[]),
            (Some("document"), Some("delete")) => (&["--vault", "--account"], &["--archive"]),
            _ => (&["--vault", "--account", "--format"], &[]),
        };
        let exact = match (args.verb(0), args.verb(1)) {
            (Some("read"), Some(_)) => args.operands.len() == 2,
            (Some("item" | "document"), Some("get" | "delete")) => true,
            (Some("vault"), Some("delete")) => args.operands.len() == 3,
            _ => false,
        };
        // An explicit `--archive=<bool>` is as settled as the bare switch.
        let controls: Vec<_> = ctx
            .argv
            .iter()
            .map(|word| {
                match word
                    .as_literal()
                    .and_then(|text| text.strip_prefix("--archive="))
                {
                    Some(value) if parse_go_cli_bool(value).is_some() => Word::literal("--archive"),
                    _ => word.clone(),
                }
            })
            .collect();
        if exact
            && op_archive(ctx.argv).is_some()
            && stated_credential_args(builder, node, &controls, values, booleans)
            && !matches!(target, ResourceExpr::Unresolved { .. })
        {
            request_exact = true;
        }
        emit_credential_effects(
            builder,
            ctx,
            node,
            operation,
            vec![target],
            attrs,
            request_exact,
        );
    }
}

/// The `--archive` setting the op CLI ends with: `Some(None)` when absent,
/// `Some(Some(value))` for the last spelling, and None when a value is not a
/// literal boolean, which the CLI rejects or leaves unknown.
fn op_archive(argv: &[Word]) -> Option<Option<bool>> {
    let mut archive = Some(None);
    for word in &argv[1..] {
        let Some(text) = word.as_literal() else {
            if word.literal_prefix().starts_with("--archive") {
                return None;
            }
            continue;
        };
        if text == "--" {
            break;
        }
        if text == "--archive" {
            archive = Some(Some(true));
        } else if let Some(value) = text.strip_prefix("--archive=") {
            archive = Some(Some(parse_go_cli_bool(value)?));
        }
    }
    archive
}
