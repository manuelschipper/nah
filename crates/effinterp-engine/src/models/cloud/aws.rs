use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, Domain, ProvenanceRef,
};

use crate::builder::PlanBuilder;
use crate::models::common::{boundary, environment_boundary, unrecognized_arguments_boundary};
use crate::models::credential::client_output::CloudAuth;
use crate::models::{CommandModel, InvocationCtx, credential};
use crate::word::Word;

use super::aws_ec2::ec2_lifecycle;
use super::aws_request_input::{AwsRequestInput, aws_request_input, aws_request_shape};
use super::aws_s3::{aws_s3, aws_s3api};
use super::cloud_args::{CLOUD_SCOPE_FLAGS, aws_service_after_globals};
use super::cloud_coverage::declare_cloud_common;
use super::object_store_transfer::object_store_stdin_upload;
use super::remote_commands::aws_ssm_remote_command;
use super::resource_delete::{
    aws_resource_delete_by_flag, cloud_resource_delete, cloud_resource_delete_effect,
    cloud_resource_delete_resolved,
};

/// AWS CLI dispatch expands readable request input before interpreting the service verb.
pub(super) struct AwsCommandModel;

impl CommandModel for AwsCommandModel {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "cloud/aws@v0"
    }
    fn command_names(&self) -> &'static [&'static str] {
        &["aws"]
    }
    // Secrets Manager and Parameter Store reads print the value they read,
    // so it can reach the next stage of a pipeline.
    fn causal_bindings(&self, argv: &[Word]) -> Vec<crate::models::ModelCausalBinding> {
        if CloudAuth::find("aws", argv).is_some() {
            return credential::credential_read_output_bindings(false);
        }
        match argv
            .get(crate::models::resource_scope_options::command_position(
                argv,
                CLOUD_SCOPE_FLAGS,
            ))
            .and_then(Word::as_literal)
        {
            Some("secretsmanager" | "ssm") => credential::credential_read_output_bindings(false),
            _ => object_store_stdin_upload("aws", argv),
        }
    }
    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        // AWS's main argparse pass recognizes these global options before
        // handing the remaining args to the service and operation parsers.
        if ctx
            .argv
            .iter()
            .skip(1)
            .take_while(|word| word.as_literal() != Some("--"))
            .any(|word| matches!(word.as_literal(), Some("--help" | "--version")))
        {
            declare_cloud_common(builder, ctx, model_node, false);
            return;
        }
        let service =
            aws_service_after_globals(ctx.argv).and_then(|(index, _)| ctx.argv[index].as_literal());
        if aws_request_shape(ctx.argv) == Some("skeleton")
            && (matches!(
                service,
                Some("ec2" | "rds" | "s3api" | "secretsmanager" | "ssm" | "cloudformation")
            ) || matches!(CloudAuth::find("aws", ctx.argv), Some(CloudAuth::AwsSts))
                || cloud_resource_delete(ctx.argv, ctx.os_dialect(builder)).is_some())
        {
            environment_boundary(
                builder,
                model_node,
                BoundaryReason::REVIEWED_COMMAND_SURFACE,
                BoundaryClass::Unmodeled,
                &["cloud", "network"],
                "AWS CLI skeleton generation prints a request template and sends no request",
            );
            return;
        }
        if let Some(auth) = CloudAuth::find("aws", ctx.argv) {
            let covered = auth.apply(builder, ctx, model_node);
            declare_cloud_common(builder, ctx, model_node, covered);
            return;
        }
        let input = aws_request_input(builder, ctx);
        let expanded;
        let ctx = match &input {
            AwsRequestInput::Read { argv, provenance } => {
                expanded = InvocationCtx {
                    argv,
                    stdin: ctx.stdin,
                    argv_provenance: Some(provenance),
                    cwd: ctx.cwd,
                    cwd_resource: ctx.cwd_resource.clone(),
                    runtime_cwd: ctx.runtime_cwd,
                    scope: ctx.scope,
                    cwd_node: ctx.cwd_node,
                    nest: ctx.nest,
                    depth: ctx.depth,
                    model_stack: ctx.model_stack.clone(),
                };
                &expanded
            }
            AwsRequestInput::Unreadable => {
                builder.boundary(Boundary {
                    reason: BoundaryReason::INPUT_DETERMINED_ARGUMENTS,
                    class: BoundaryClass::Unresolved,
                    scope: BoundaryScope::Invocation,
                    affected_resource: None,
                    callee: None,
                    domains: vec![Domain::new("cloud"), Domain::new("network")],
                    provenance: vec![model_node],
                    limit: None,
                    detail: Some(
                        "AWS CLI request input supplies parameters nah does not read".into(),
                    ),
                });
                ctx
            }
            AwsRequestInput::Absent => ctx,
        };
        let argv = ctx.argv;
        let command =
            crate::models::resource_scope_options::command_position(argv, CLOUD_SCOPE_FLAGS);
        let service = argv.get(command).and_then(Word::as_literal);
        let credential_covered = match service {
            Some("secretsmanager") => {
                Some(credential::aws_secrets_manager(builder, ctx, model_node))
            }
            Some("ssm")
                if matches!(
                    argv.get(command + 1).and_then(Word::as_literal),
                    Some(
                        "get-parameter"
                            | "get-parameters"
                            | "get-parameters-by-path"
                            | "put-parameter"
                            | "delete-parameter"
                            | "delete-parameters"
                            | "describe-parameters"
                    )
                ) =>
            {
                Some(credential::aws_ssm_parameters(builder, ctx, model_node))
            }
            _ => None,
        };
        declare_cloud_common(
            builder,
            ctx,
            model_node,
            credential_covered
                .unwrap_or_else(|| cloud_resource_delete_resolved(argv, ctx.os_dialect(builder))),
        );
        if credential_covered.is_some() {
            return;
        }
        if let Some(delete) = cloud_resource_delete(argv, ctx.os_dialect(builder)) {
            cloud_resource_delete_effect(builder, ctx, model_node, &delete);
            return;
        }
        // The scope reading takes a reviewed global option's separate value
        // (`aws --output json ec2 ...`) as the service; termination is read
        // with every reviewed global option, as the other deletes are.
        if let Some((service, unknown)) = aws_service_after_globals(argv)
            && argv.get(service).and_then(Word::as_literal) == Some("ec2")
            && argv.get(service + 1).and_then(Word::as_literal) == Some("terminate-instances")
        {
            if !unknown.is_empty() {
                unrecognized_arguments_boundary(
                    builder,
                    model_node,
                    &["cloud", "network"],
                    &unknown,
                );
                builder.argument_rejection(model_node, "AWS CLI may reject these global options");
            }
            ec2_lifecycle(builder, ctx, model_node, service + 1);
            return;
        }
        match service {
            Some("s3") => aws_s3(builder, ctx, model_node),
            Some("s3api") => aws_s3api(builder, ctx, model_node),
            Some("ec2") => ec2_lifecycle(builder, ctx, model_node, command + 1),
            Some("rds") => boundary(
                builder,
                model_node,
                BoundaryReason::UNMODELED_SUBCOMMAND,
                BoundaryClass::Unmodeled,
                &["cloud", "network"],
                "aws rds subcommand",
            ),
            Some("cloudformation") => {
                if argv.get(command + 1).and_then(Word::as_literal) == Some("delete-stack") {
                    aws_resource_delete_by_flag(
                        builder,
                        ctx,
                        model_node,
                        "aws",
                        "cloudformation",
                        "stack",
                        "--stack-name",
                    );
                } else {
                    boundary(
                        builder,
                        model_node,
                        BoundaryReason::UNMODELED_SUBCOMMAND,
                        BoundaryClass::Unmodeled,
                        &["cloud", "network"],
                        "aws cloudformation subcommand",
                    );
                }
            }
            Some("ssm") => aws_ssm_remote_command(builder, ctx, model_node),
            _ => boundary(
                builder,
                model_node,
                BoundaryReason::UNMODELED_SUBCOMMAND,
                BoundaryClass::Unmodeled,
                &["cloud", "network"],
                "aws service",
            ),
        }
    }
}
