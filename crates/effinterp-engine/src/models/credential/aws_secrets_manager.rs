//! AWS Secrets Manager certifies batch reads only when the IDs are adjacent and the response still selects their values.

use super::aws_credential_options::{
    AWS_LISTING_VALUES, AWS_OUTPUT_SWITCHES, AWS_OUTPUT_VALUES, AWS_PRINTING_FORMATS,
    aws_adjacent_list_len,
};
use super::credential_cli_args::{CredentialArgs, stated_credential_args};
use super::credential_effects::{
    credential_flag_attr, credential_unmodeled_subcommand, emit_credential_effects,
    emit_credential_metadata_read, mark_credential_delete_recoverable,
};
use super::credential_read_output::credential_output_prints;
use super::credential_resource::named_credential_resource;
use super::jmespath::{JmespathValuePathStep, jmespath_query_prints};
use super::{CREDENTIAL_DELETE, CREDENTIAL_READ, CREDENTIAL_WRITE};
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::Attrs;
use crate::word::Word;
use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, BoundaryScope, Domain, ProvenanceRef,
};

/// AWS Secrets Manager coverage closes when the request grammar and selected output are known.
pub(crate) fn aws_secrets_manager(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
) -> bool {
    let args = CredentialArgs::parse(
        ctx.argv,
        &[
            "--secret-id",
            "--secret-id-list",
            "--filters",
            "--name",
            "--version-id",
            "--version-stage",
            "--recovery-window-in-days",
            "--secret-string",
            "--secret-binary",
            "--region",
            "--profile",
            "--endpoint-url",
            "--query",
            "--output",
        ],
    );
    // A batch read names its secrets in the words following --secret-id-list.
    let batch = args.verb(1) == Some("batch-get-secret-value");
    let batch_ids: Vec<_> = if batch {
        args.flag("--secret-id-list")
            .into_iter()
            .chain(args.operands.iter().skip(2))
            .collect()
    } else {
        Vec::new()
    };
    // AWS expands parameter-file URLs before interpreting the secret selector
    // or version controls; the URL itself is not a secret identity.
    if [
        "--secret-id",
        "--version-id",
        "--version-stage",
        "--recovery-window-in-days",
    ]
    .iter()
    .filter_map(|name| args.flag(name))
    .chain(batch_ids.iter().copied())
    .filter_map(Word::as_literal)
    .any(|value| value.starts_with("file://") || value.starts_with("fileb://"))
    {
        builder.boundary(Boundary {
            reason: BoundaryReason::UNRECOVERABLE_SOURCE,
            class: BoundaryClass::Unresolved,
            scope: BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: ["credential", "filesystem", "network"]
                .into_iter()
                .map(Domain::new)
                .collect(),
            provenance: vec![node],
            limit: None,
            detail: Some("AWS Secrets Manager parameter values come from an unread file".into()),
        });
        return false;
    }
    let mut attrs = Attrs::new();
    let mut request_exact = false;
    let operation = match args.verb(1) {
        Some("get-secret-value") => {
            args.attr(&mut attrs, "version", &["--version-id", "--version-stage"]);
            attrs.insert("mode".into(), AttrValue::String("value".into()));
            attrs.insert("workflow".into(), AttrValue::String("ordinary".into()));
            attrs.insert("purpose".into(), AttrValue::String("explicit".into()));
            let values = [
                &[
                    "--secret-id",
                    "--version-id",
                    "--version-stage",
                    "--region",
                    "--profile",
                    "--endpoint-url",
                ][..],
                AWS_OUTPUT_VALUES,
            ]
            .concat();
            if stated_credential_args(builder, node, ctx.argv, &values, AWS_OUTPUT_SWITCHES)
                && credential_output_prints(&args, &["--query"], |query| {
                    jmespath_query_prints(query, &[JmespathValuePathStep::Key("SecretString")])
                        || jmespath_query_prints(
                            query,
                            &[JmespathValuePathStep::Key("SecretBinary")],
                        )
                })
                && credential_output_prints(&args, &["--output"], |output| {
                    AWS_PRINTING_FORMATS.contains(&output)
                })
                && args.flag("--secret-id").is_some()
                && args.operands.len() == 2
            {
                request_exact = true;
            }
            CREDENTIAL_READ
        }
        // The response lists each secret found under `SecretValues`, and at
        // most one per requested name. --filters selects secrets the
        // invocation does not name.
        Some("batch-get-secret-value") => {
            attrs.insert("mode".into(), AttrValue::String("value".into()));
            attrs.insert("workflow".into(), AttrValue::String("ordinary".into()));
            attrs.insert("purpose".into(), AttrValue::String("explicit".into()));
            let values = [
                &[
                    "--secret-id-list",
                    "--region",
                    "--profile",
                    "--endpoint-url",
                ][..],
                AWS_OUTPUT_VALUES,
            ]
            .concat();
            let bound = Some(batch_ids.len());
            if stated_credential_args(builder, node, ctx.argv, &values, AWS_OUTPUT_SWITCHES)
                && credential_output_prints(&args, &["--query"], |query| {
                    ["SecretString", "SecretBinary"].iter().any(|field| {
                        jmespath_query_prints(
                            query,
                            &[
                                JmespathValuePathStep::Key("SecretValues"),
                                JmespathValuePathStep::Each(bound),
                                JmespathValuePathStep::Key(field),
                            ],
                        )
                    })
                })
                && credential_output_prints(&args, &["--output"], |output| {
                    AWS_PRINTING_FORMATS.contains(&output)
                })
                && (1..=20).contains(&batch_ids.len())
                // Secret names and ARNs use only these characters; anything
                // else, such as a JSON list, is not one secret id.
                && batch_ids.iter().all(|id| {
                    id.as_literal().is_some_and(|text| {
                        !text.is_empty()
                            && text.bytes().all(|byte| {
                                byte.is_ascii_alphanumeric() || b"/_+=.@-:".contains(&byte)
                            })
                    })
                })
                && aws_adjacent_list_len(ctx.argv, "--secret-id-list") == batch_ids.len()
                && args.operands.len() == 1 + batch_ids.len()
            {
                request_exact = true;
            }
            CREDENTIAL_READ
        }
        Some("put-secret-value" | "create-secret") => CREDENTIAL_WRITE,
        Some("restore-secret") => {
            credential_flag_attr(&mut attrs, "restore");
            CREDENTIAL_WRITE
        }
        Some("delete-secret") => {
            args.attr(
                &mut attrs,
                "recovery_window",
                &["--recovery-window-in-days"],
            );
            let mut destroy = false;
            let strict_controls = stated_credential_args(
                builder,
                node,
                ctx.argv,
                &[
                    "--secret-id",
                    "--recovery-window-in-days",
                    "--region",
                    "--profile",
                    "--endpoint-url",
                ],
                &[
                    "--force-delete-without-recovery",
                    "--no-force-delete-without-recovery",
                ],
            );
            let mut controls_known = true;
            for word in ctx.argv {
                // Cloud dispatch expands readable request input into options;
                // input still here was not read and may set the force mode.
                if word.as_literal().is_none() || word.literal_prefix().starts_with("--cli-input-")
                {
                    controls_known = false;
                }
                if matches!(
                    word.as_literal(),
                    Some("--force-delete-without-recovery" | "--no-force-delete-without-recovery")
                ) || word
                    .literal_prefix()
                    .starts_with("--force-delete-without-recovery=")
                {
                    destroy = matches!(
                        word.as_literal(),
                        Some(
                            "--force-delete-without-recovery"
                                | "--force-delete-without-recovery=true"
                        )
                    );
                }
            }
            if destroy {
                credential_flag_attr(&mut attrs, "destroy");
            } else if controls_known {
                // Without the force flag the secret sits in its recovery window
                // and `restore-secret` brings it back.
                mark_credential_delete_recoverable(&mut attrs);
            }
            if controls_known {
                let recovery_ok = args.flag("--recovery-window-in-days").is_none_or(|word| {
                    word.as_literal().is_some_and(|text| {
                        text.parse::<u32>()
                            .is_ok_and(|days| (7..=30).contains(&days))
                    }) && args.flag("--force-delete-without-recovery").is_none()
                        && args.flag("--no-force-delete-without-recovery").is_none()
                });
                if strict_controls
                    && recovery_ok
                    && args.flag("--secret-id").is_some()
                    && args.operands.len() == 2
                {
                    request_exact = true;
                }
            }
            CREDENTIAL_DELETE
        }
        // These respond with names, ARNs and metadata, never SecretString or
        // SecretBinary.
        Some(verb @ ("list-secrets" | "describe-secret" | "list-secret-version-ids")) => {
            let (own, switches): (&[&str], &[&str]) = match verb {
                "list-secrets" => (
                    &["--filters", "--sort-order", "--sort-by"],
                    &[
                        "--include-planned-deletion",
                        "--no-include-planned-deletion",
                    ],
                ),
                "describe-secret" => (&["--secret-id"], &[]),
                _ => (
                    &["--secret-id"],
                    &["--include-deprecated", "--no-include-deprecated"],
                ),
            };
            let covered = emit_credential_metadata_read(
                builder,
                ctx,
                node,
                Some(2..=2),
                &[own, AWS_LISTING_VALUES, AWS_OUTPUT_VALUES].concat(),
                &[switches, &["--no-paginate"], AWS_OUTPUT_SWITCHES].concat(),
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
    let scope = super::aws_credential_options::aws_credential_scope(&args);
    let targets = if batch && !batch_ids.is_empty() && args.flag("--filters").is_none() {
        batch_ids
            .into_iter()
            .map(|id| named_credential_resource("aws-secretsmanager", scope.as_ref(), Some(id)))
            .collect()
    } else {
        vec![named_credential_resource(
            "aws-secretsmanager",
            scope.as_ref(),
            args.flag("--secret-id").or_else(|| args.flag("--name")),
        )]
    };
    emit_credential_effects(builder, ctx, node, operation, targets, attrs, request_exact)
}
