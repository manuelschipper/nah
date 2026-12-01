//! Azure Key Vault shares a vault across secrets, keys and certificates, each in its own namespace.

use super::credential_cli_args::{CredentialArgs, stated_credential_args};
use super::credential_effects::{
    credential_flag_attr, credential_unmodeled_subcommand, emit_credential_effects,
    emit_credential_metadata_read, mark_credential_delete_recoverable,
};
use super::credential_read_output::{credential_output_prints, names_stdout_device};
use super::credential_resource::{
    credential_store_resource, join_credential_path, named_credential_resource,
};
use super::jmespath::{JmespathValuePathStep, jmespath_query_prints};
use super::{CREDENTIAL_DELETE, CREDENTIAL_READ, CREDENTIAL_WRITE};
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::{Attrs, arg_effect};
use crate::value::unresolved_resource;
use crate::word::Word;
use effinterp_proto::{AttrValue, CoverageLevel, Domain, ProvenanceRef, ResourceExpr};

const AZ_OUTPUT_VALUES: &[&str] = &["--query", "--output", "-o"];
const AZ_OUTPUT_SWITCHES: &[&str] = &["--only-show-errors"];

// Azure output formats that print the response. `none` suppresses it.
pub(super) const AZ_PRINTING_FORMATS: &[&str] = &["json", "jsonc", "table", "tsv", "yaml", "yamlc"];

const AZ_KEYVAULT_VALUES: &[&str] = &[
    "--vault-name",
    "--name",
    "-n",
    "--id",
    "--value",
    "--subscription",
    "--version",
    "--query",
    "--output",
    "-o",
    "--location",
    "-l",
    "--resource-group",
    "-g",
    "--file",
    "-f",
    "--encoding",
    "-e",
];
/// Whether `az keyvault secret download` writes the secret to its own
/// standard output.
pub(crate) fn az_keyvault_download_to_stdout(argv: &[Word]) -> bool {
    let args = CredentialArgs::parse(argv, AZ_KEYVAULT_VALUES);
    args.flag("--file")
        .or_else(|| args.flag("-f"))
        .is_some_and(names_stdout_device)
}
/// The exact-request check only consults output selection for a secret show.
pub(crate) fn az_keyvault(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
) -> bool {
    let args = CredentialArgs::parse(ctx.argv, AZ_KEYVAULT_VALUES);
    let name = args.flag("--name").or_else(|| args.flag("-n"));
    // A data-plane object ID is https://VAULT.vault.azure.net/COLLECTION/NAME[/VERSION];
    // the SDK reads the vault, name and version from it whatever the collection.
    let id = args.flag("--id").map(|id| {
        id.as_literal()
            .and_then(|id| id.strip_prefix("https://"))
            .and_then(|id| id.split_once(".vault.azure.net/"))
            .and_then(|(vault, path)| {
                let mut segments = path.trim_end_matches('/').split('/').skip(1);
                let object = segments.next().filter(|name| !name.is_empty())?;
                let version = segments.next();
                segments
                    .next()
                    .is_none()
                    .then(|| (Word::literal(vault), Word::literal(object), version))
            })
    });
    let mut attrs = Attrs::new();
    let mut request_exact = false;
    let (operation, target) = match (args.verb(1), args.verb(2)) {
        (Some(verb @ ("purge" | "delete")), None) => {
            if verb == "purge" {
                credential_flag_attr(&mut attrs, "destroy");
            } else {
                // A deleted vault stays recoverable until it is purged or its
                // retention period ends.
                mark_credential_delete_recoverable(&mut attrs);
            }
            (
                CREDENTIAL_DELETE,
                credential_store_resource("azure-keyvault", name),
            )
        }
        (
            Some(kind @ ("secret" | "key" | "certificate")),
            Some(verb @ ("show" | "set" | "delete" | "purge" | "download")),
        ) if kind == "secret" || matches!(verb, "delete" | "purge") => {
            let operation = match verb {
                "show" | "download" => CREDENTIAL_READ,
                "set" => CREDENTIAL_WRITE,
                _ => CREDENTIAL_DELETE,
            };
            match verb {
                "purge" => credential_flag_attr(&mut attrs, "destroy"),
                // Key Vault soft delete is not optional: a deleted object stays
                // recoverable until it is purged or the retention period ends.
                "delete" => mark_credential_delete_recoverable(&mut attrs),
                _ => {}
            }
            let (vault, object) = match &id {
                Some(Some((vault, object, version))) => {
                    if let Some(version) = version {
                        attrs.insert("version".into(), AttrValue::String((*version).into()));
                    }
                    (Some(vault), Some(object))
                }
                Some(None) => (None, None),
                None => (args.flag("--vault-name"), name),
            };
            // Secrets, keys and certificates share a vault but not a namespace.
            let object = object.map(|object| {
                if kind == "secret" {
                    object.clone()
                } else {
                    join_credential_path(Some(&Word::literal(format!("{kind}s"))), Some(object))
                        .unwrap()
                }
            });
            let target = if vault.is_none() {
                unresolved_resource("credential")
            } else {
                named_credential_resource("azure-keyvault", vault, object.as_ref())
            };
            (operation, target)
        }
        // These list secret identifiers and attributes without their values.
        (Some("secret"), Some(verb @ ("list" | "list-versions" | "list-deleted"))) => {
            let own: &[&str] = if verb == "list-versions" {
                &["--vault-name", "--id", "--name", "-n", "--maxresults"]
            } else {
                &["--vault-name", "--id", "--maxresults"]
            };
            let covered = emit_credential_metadata_read(
                builder,
                ctx,
                node,
                Some(3..=3),
                &[own, &["--subscription"], AZ_OUTPUT_VALUES].concat(),
                AZ_OUTPUT_SWITCHES,
                true,
            );
            if !covered {
                credential_unmodeled_subcommand(builder, node);
            }
            return covered;
        }
        _ => {
            credential_unmodeled_subcommand(builder, node);
            return false;
        }
    };
    let file = args.flag("--file").or_else(|| args.flag("-f"));
    let exact = match (args.verb(1), args.verb(2)) {
        (Some("purge"), None) => {
            stated_credential_args(
                builder,
                node,
                ctx.argv,
                &["--name", "-n", "--location", "-l", "--subscription"],
                &[],
            ) && name.is_some()
        }
        (Some("delete"), None) => {
            stated_credential_args(
                builder,
                node,
                ctx.argv,
                &["--name", "-n", "--resource-group", "-g", "--subscription"],
                &[],
            ) && name.is_some()
        }
        (Some(_), Some(verb @ ("show" | "delete" | "purge" | "download"))) => {
            let mut values = [&["--subscription"][..], AZ_OUTPUT_VALUES].concat();
            if id.is_some() {
                values.push("--id");
            } else {
                values.extend(["--vault-name", "--name", "-n"]);
            }
            if verb == "download" {
                values.extend(["--file", "-f", "--encoding", "-e"]);
            }
            args.operands.len() == 3
                // --file and -f are one option whose last spelling wins.
                && (verb != "download"
                    || file.is_some() && !(args.flag("--file").is_some() && args.flag("-f").is_some()))
                && (id.is_some() || args.flag("--vault-name").is_some() && name.is_some())
                && stated_credential_args(builder, node, ctx.argv, &values, AZ_OUTPUT_SWITCHES)
                && (verb != "show"
                    || credential_output_prints(&args, &["--query"], |query| {
                        jmespath_query_prints(query, &[JmespathValuePathStep::Key("value")])
                    }) && credential_output_prints(&args, &["--output", "-o"], |output| {
                        AZ_PRINTING_FORMATS.contains(&output)
                    }))
        }
        _ => false,
    };
    let exact = exact
        && !matches!(target, ResourceExpr::Unresolved { .. })
        && [args.flag("--vault-name"), name]
            .into_iter()
            .flatten()
            .all(|word| {
                word.as_literal().is_some_and(|text| {
                    !text.is_empty()
                        && text
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                })
            });
    if operation == CREDENTIAL_READ && args.verb(2) == Some("download") {
        let output = if file.is_some_and(names_stdout_device) {
            "stdout"
        } else {
            "file"
        };
        attrs.insert("output".into(), AttrValue::String(output.into()));
        if let Some(file) = file {
            builder.declare_coverage(Domain::new("filesystem"), CoverageLevel::Full);
            arg_effect(
                builder,
                ctx,
                node,
                0,
                "filesystem.write",
                ctx.resolve_fs_word(file),
                Attrs::new(),
            );
        }
    }
    if exact {
        request_exact = true;
        if operation == CREDENTIAL_READ {
            attrs.insert("mode".into(), AttrValue::String("value".into()));
            attrs.insert("workflow".into(), AttrValue::String("ordinary".into()));
            attrs.insert("purpose".into(), AttrValue::String("explicit".into()));
        }
    } else if matches!(operation, CREDENTIAL_READ | CREDENTIAL_DELETE) {
        credential_unmodeled_subcommand(builder, node);
    }
    args.attr(&mut attrs, "version", &["--version"]);
    emit_credential_effects(
        builder,
        ctx,
        node,
        operation,
        vec![target],
        attrs,
        request_exact,
    )
}
