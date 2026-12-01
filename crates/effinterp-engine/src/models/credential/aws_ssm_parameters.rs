//! AWS SSM Parameter Store certifies disclosure of a secret value only for a decrypting read.

use super::aws_credential_options::{
    AWS_LISTING_VALUES, AWS_OUTPUT_SWITCHES, AWS_OUTPUT_VALUES, AWS_PRINTING_FORMATS,
    aws_adjacent_list_len,
};
use super::credential_cli_args::{CredentialArgs, stated_credential_args};
use super::credential_effects::{
    credential_flag_attr, credential_unmodeled_subcommand, emit_credential_effects,
    emit_credential_metadata_read,
};
use super::credential_read_output::credential_output_prints;
use super::credential_resource::named_credential_resource;
use super::jmespath::{JmespathValuePathStep, jmespath_query_prints};
use super::{CREDENTIAL_DELETE, CREDENTIAL_READ, CREDENTIAL_WRITE};
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::Attrs;
use crate::value::unresolved_resource;
use effinterp_proto::{AttrValue, ProvenanceRef};

/// Returns the grammar audit result that the AWS dispatcher uses for coverage.
pub(crate) fn aws_ssm_parameters(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
) -> bool {
    let args = CredentialArgs::parse(
        ctx.argv,
        &[
            "--name",
            "--names",
            "--path",
            "--value",
            "--type",
            "--region",
            "--profile",
            "--endpoint-url",
            "--query",
            "--output",
        ],
    );
    let mut attrs = Attrs::new();
    let mut request_exact = false;
    let operation = match args.verb(1) {
        Some("get-parameter" | "get-parameters") => CREDENTIAL_READ,
        // A hierarchy read returns every parameter under the path, and with
        // --recursive every parameter below it.
        Some("get-parameters-by-path") => {
            if args.flag("--recursive").is_some() && args.flag("--no-recursive").is_none() {
                credential_flag_attr(&mut attrs, "recursive");
            }
            CREDENTIAL_READ
        }
        Some("put-parameter") => CREDENTIAL_WRITE,
        Some("delete-parameter" | "delete-parameters") => {
            credential_flag_attr(&mut attrs, "destroy");
            CREDENTIAL_DELETE
        }
        // The response describes each parameter and carries no value.
        Some("describe-parameters") => {
            let covered = emit_credential_metadata_read(
                builder,
                ctx,
                node,
                Some(2..=2),
                &[
                    &["--filters", "--parameter-filters"][..],
                    AWS_LISTING_VALUES,
                    AWS_OUTPUT_VALUES,
                ]
                .concat(),
                &[
                    &["--shared", "--no-shared", "--no-paginate"][..],
                    AWS_OUTPUT_SWITCHES,
                ]
                .concat(),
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
    let names: Vec<_> = if matches!(args.verb(1), Some("get-parameters" | "delete-parameters")) {
        args.flag("--names")
            .into_iter()
            .chain(args.operands.iter().skip(2))
            .collect()
    } else if args.verb(1) == Some("get-parameters-by-path") {
        args.flag("--path").into_iter().collect()
    } else {
        args.flag("--name").into_iter().collect()
    };
    if matches!(operation, CREDENTIAL_READ | CREDENTIAL_DELETE) {
        let plural = matches!(args.verb(1), Some("get-parameters" | "delete-parameters"));
        let by_path = args.verb(1) == Some("get-parameters-by-path");
        let name_flag = match (plural, by_path) {
            (true, _) => "--names",
            (_, true) => "--path",
            _ => "--name",
        };
        let values = [
            &[name_flag, "--region", "--profile", "--endpoint-url"][..],
            AWS_OUTPUT_VALUES,
        ]
        .concat();
        let booleans = match (operation, by_path) {
            (CREDENTIAL_READ, true) => &[
                "--with-decryption",
                "--no-with-decryption",
                "--recursive",
                "--no-recursive",
            ][..],
            (CREDENTIAL_READ, false) => &["--with-decryption", "--no-with-decryption"][..],
            _ => &[][..],
        };
        let adjacent_names = aws_adjacent_list_len(ctx.argv, name_flag);
        // get-parameter responds with one `Parameter`; the plural and path
        // reads respond with a `Parameters` list, which for get-parameters
        // holds at most one parameter per requested name.
        let bound = plural.then_some(names.len());
        let value_path: &[JmespathValuePathStep] = if plural || by_path {
            &[
                JmespathValuePathStep::Key("Parameters"),
                JmespathValuePathStep::Each(bound),
                JmespathValuePathStep::Key("Value"),
            ]
        } else {
            &[
                JmespathValuePathStep::Key("Parameter"),
                JmespathValuePathStep::Key("Value"),
            ]
        };
        // What the response prints decides only whether a read discloses the
        // value; a deletion happens whatever its response shows.
        let exact = stated_credential_args(
            builder,
            node,
            ctx.argv,
            &values,
            &[booleans, AWS_OUTPUT_SWITCHES].concat(),
        ) && (operation != CREDENTIAL_READ
            || credential_output_prints(&args, &["--query"], |query| {
                jmespath_query_prints(query, value_path)
            }) && credential_output_prints(&args, &["--output"], |output| {
                AWS_PRINTING_FORMATS.contains(&output)
            }))
            && !names.is_empty()
            && names.len() <= if plural { 10 } else { 1 }
            && args.operands.len() == 2 + if plural { names.len() - 1 } else { 0 }
            && (!plural || adjacent_names == names.len())
            && !(args.flag("--with-decryption").is_some()
                && args.flag("--no-with-decryption").is_some())
            && !(args.flag("--recursive").is_some() && args.flag("--no-recursive").is_some())
            && names.iter().all(|name| {
                name.as_literal().is_some_and(|text| {
                    !text.is_empty()
                        && text.len() <= 2048
                        && text.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric()
                                || matches!(byte, b'/' | b':' | b'.' | b'_' | b'-')
                        })
                        && !text.starts_with("file:")
                        && !text.starts_with("fileb:")
                })
            });
        if exact {
            request_exact = true;
            if operation == CREDENTIAL_READ {
                // Without --with-decryption a SecureString comes back
                // encrypted and a String parameter may be plain
                // configuration, so only a decrypting read proves the value.
                if args.flag("--with-decryption").is_some() {
                    attrs.insert("mode".into(), AttrValue::String("value".into()));
                }
                attrs.insert("workflow".into(), AttrValue::String("ordinary".into()));
                attrs.insert("purpose".into(), AttrValue::String("explicit".into()));
            }
        } else {
            credential_unmodeled_subcommand(builder, node);
        }
    }
    let scope = super::aws_credential_options::aws_credential_scope(&args);
    let targets = if names.is_empty() {
        vec![unresolved_resource("credential")]
    } else {
        names
            .into_iter()
            .map(|name| named_credential_resource("aws-ssm", scope.as_ref(), Some(name)))
            .collect()
    };
    emit_credential_effects(builder, ctx, node, operation, targets, attrs, request_exact)
}
