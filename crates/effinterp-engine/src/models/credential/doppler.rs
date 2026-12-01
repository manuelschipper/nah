//! Doppler secret requests can be exact with the project or config supplied by local configuration.

use super::credential_cli_args::{CredentialArgs, parse_go_cli_bool, stated_credential_args};
use super::credential_effects::{
    credential_flag_attr, credential_unmodeled_subcommand, emit_credential_effects,
    emit_credential_metadata_read, mark_credential_delete_recoverable,
};
use super::credential_read_output::credential_read_output_bindings;
use super::credential_resource::{
    credential_resource, credential_store_resource, join_credential_path, named_secret_targets,
};
use super::doppler_run::doppler_run;
use super::{CREDENTIAL_DELETE, CREDENTIAL_READ, CREDENTIAL_WRITE};
use crate::builder::PlanBuilder;
use crate::models::common::{Attrs, arg_effect, fs_full_no_spawn};
use crate::models::{CommandModel, InvocationCtx, ModelCausalBinding};
use crate::value::unresolved_resource;
use crate::word::{Word, WordPart};
use effinterp_proto::{AttrValue, ProvenanceRef, ResourceExpr};

pub(super) struct Doppler;
impl CommandModel for Doppler {
    fn domains(&self) -> &'static [&'static str] {
        &["credential", "network", "process"]
    }

    fn id(&self) -> &'static str {
        "credential/doppler@v0"
    }
    fn command_names(&self) -> &'static [&'static str] {
        &["doppler"]
    }
    fn causal_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        let args = CredentialArgs::parse(argv, DOPPLER_VALUE_FLAGS);
        credential_read_output_bindings(
            args.verb(1) == Some("download")
                && args.flag("--no-file").and_then(Word::as_literal) != Some("true"),
        )
    }
    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
        fs_full_no_spawn(builder);
        let args = CredentialArgs::parse(ctx.argv, DOPPLER_VALUE_FLAGS);
        if ["--help", "-h"].iter().any(|flag| {
            args.flag(flag)
                .and_then(Word::as_literal)
                .and_then(parse_go_cli_bool)
                == Some(true)
        }) || args.verb(0) == Some("help")
        {
            return;
        }
        let mut attrs = Attrs::new();
        let mut request_exact = false;
        let project = args.flag("--project").or_else(|| args.flag("-p"));
        let config = args.flag("--config").or_else(|| args.flag("-c"));
        let project_config = join_credential_path(project, config);
        let store = join_credential_path(args.flag("--api-host"), project_config.as_ref());
        if args.verb(0) == Some("run") {
            doppler_run(builder, ctx, node, store.as_ref());
            return;
        }
        // Listing prints every secret's value unless its last --only-names is true.
        let names_only = args
            .flag("--only-names")
            .is_some_and(|value| value.as_literal() != Some("false"));
        let (operation, targets) = match (args.verb(0), args.verb(1)) {
            (Some("secrets"), None) if !names_only => (
                CREDENTIAL_READ,
                vec![credential_resource("doppler", store.as_ref(), None)],
            ),
            (Some("secrets"), Some(verb @ ("get" | "download" | "set" | "delete"))) => {
                let operation = match verb {
                    "get" | "download" => CREDENTIAL_READ,
                    "set" => CREDENTIAL_WRITE,
                    _ => CREDENTIAL_DELETE,
                };
                if verb == "delete" {
                    // Secret deletions can be rolled back from the config log.
                    mark_credential_delete_recoverable(&mut attrs);
                }
                (
                    operation,
                    if verb == "download" {
                        vec![credential_resource("doppler", store.as_ref(), None)]
                    } else {
                        named_secret_targets(
                            "doppler",
                            store.as_ref(),
                            &args.operands[2..],
                            verb == "set",
                            verb == "get",
                        )
                    },
                )
            }
            (Some("projects"), Some("delete")) => {
                credential_flag_attr(&mut attrs, "destroy");
                (
                    CREDENTIAL_DELETE,
                    vec![credential_store_resource(
                        "doppler",
                        args.operands.get(2).or(project),
                    )],
                )
            }
            // A config, or an environment with every config in it, is deleted
            // with its secrets; neither has a restore command.
            (Some("configs" | "environments"), Some("delete")) => {
                credential_flag_attr(&mut attrs, "destroy");
                let name = if args.verb(0) == Some("configs") {
                    args.operands.get(2).or(config)
                } else {
                    args.operands.get(2)
                };
                (
                    CREDENTIAL_DELETE,
                    vec![match (project, name) {
                        (Some(_), Some(_)) => credential_store_resource(
                            "doppler",
                            join_credential_path(project, name).as_ref(),
                        ),
                        _ => unresolved_resource("credential"),
                    }],
                )
            }
            _ => {
                // A names-only listing and the project list carry no value.
                let (words, switches): (_, &[&str]) = match (args.verb(0), args.verb(1)) {
                    (Some("secrets"), None) if names_only => {
                        (Some(1..=1), &["--only-names", "--json"])
                    }
                    (Some("projects"), None) => (Some(1..=1), &["--json"]),
                    (Some("projects"), Some("list")) => (Some(2..=2), &["--json"]),
                    _ => (None, &[]),
                };
                if !emit_credential_metadata_read(
                    builder,
                    ctx,
                    node,
                    words,
                    &["--project", "-p", "--config", "-c"],
                    switches,
                    true,
                ) {
                    credential_unmodeled_subcommand(builder, node);
                }
                return;
            }
        };
        if operation == CREDENTIAL_READ {
            attrs.insert("mode".into(), AttrValue::String("value".into()));
            attrs.insert("workflow".into(), AttrValue::String("ordinary".into()));
            attrs.insert("purpose".into(), AttrValue::String("explicit".into()));
            let download = args.verb(1) == Some("download");
            let to_file =
                download && args.flag("--no-file").and_then(Word::as_literal) != Some("true");
            attrs.insert(
                "selector".into(),
                AttrValue::String(
                    if download || args.operands.len() <= 2 {
                        "store"
                    } else {
                        "secret_name"
                    }
                    .into(),
                ),
            );
            attrs.insert(
                "output".into(),
                AttrValue::String(if to_file { "file" } else { "stdout" }.into()),
            );
            if download {
                args.attr(&mut attrs, "format", &["--format"]);
                if to_file {
                    // Download writes encrypted secrets; its status message is not the payload.
                    let default = match args.flag("--format").and_then(Word::as_literal) {
                        None | Some("json") => Word::literal("doppler.json"),
                        Some("dotnet-json") => Word::literal("appsettings.json"),
                        Some("env" | "docker" | "env-no-quotes") => Word::literal("doppler.env"),
                        Some("yaml") => Word::literal("secrets.yaml"),
                        _ => Word::new(vec![WordPart::Unknown]),
                    };
                    let output = args.operands.get(2).unwrap_or(&default);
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
            } else if args.flag("--json").and_then(Word::as_literal) == Some("true") {
                attrs.insert("format".into(), AttrValue::String("json".into()));
            } else if args.flag("--plain").and_then(Word::as_literal) == Some("true") {
                attrs.insert("format".into(), AttrValue::String("plain".into()));
            }
        }
        // An omitted --project or --config is resolved from the local doppler
        // configuration: the request is still exact, but its target then
        // names only the part the invocation gives.
        let exact = match (args.verb(0), args.verb(1)) {
            (Some("secrets"), None) => args.operands.len() == 1,
            (Some("secrets"), Some("get" | "delete")) => true,
            (Some("secrets"), Some("download")) => args.operands.len() <= 3,
            (Some("projects"), Some("delete")) => {
                args.operands.len() == 3 || args.operands.len() == 2 && project.is_some()
            }
            (Some("configs"), Some("delete")) => {
                args.operands.len() == 3 || args.operands.len() == 2 && config.is_some()
            }
            (Some("environments"), Some("delete")) => args.operands.len() == 3,
            _ => false,
        };
        // The last --only-names decides, so its repetitions are one control.
        let controls: Vec<_> = ctx
            .argv
            .iter()
            .filter(|word| {
                args.verb(1).is_some()
                    || word
                        .as_literal()
                        .is_none_or(|text| text.split('=').next() != Some("--only-names"))
            })
            .cloned()
            .collect();
        if exact
            && (args.flag("--no-file").is_none() || args.verb(1) == Some("download"))
            && stated_credential_args(
                builder,
                node,
                &controls,
                &[
                    "--project",
                    "-p",
                    "--config",
                    "-c",
                    "--token",
                    "-t",
                    "--format",
                    "--configuration",
                    "--api-host",
                    "--config-dir",
                    "--scope",
                ],
                &[
                    "--plain",
                    "--raw",
                    "--json",
                    "--silent",
                    "--yes",
                    "-y",
                    "--no-file",
                ],
            )
            && targets
                .iter()
                .all(|target| !matches!(target, ResourceExpr::Unresolved { .. }))
        {
            request_exact = true;
        }
        emit_credential_effects(builder, ctx, node, operation, targets, attrs, request_exact);
    }
}

const DOPPLER_VALUE_FLAGS: &[&str] = &[
    "--project",
    "-p",
    "--config",
    "-c",
    "--format",
    "--token",
    "-t",
    "--configuration",
    "--api-host",
    "--config-dir",
    "--scope",
    "--command",
];
