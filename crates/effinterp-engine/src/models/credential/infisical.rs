//! Infisical addresses secrets by project, environment and folder path.

use super::credential_cli_args::{CredentialArgs, parse_go_cli_bool, stated_credential_args};
use super::credential_effects::{
    credential_unmodeled_subcommand, emit_credential_effects, mark_credential_delete_recoverable,
};
use super::credential_read_output::credential_read_output_bindings;
use super::credential_resource::{
    credential_resource, join_credential_path, named_credential_resource, named_secret_targets,
};
use super::{CREDENTIAL_DELETE, CREDENTIAL_READ, CREDENTIAL_WRITE};
use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, scan_with_named_values};
use crate::models::common::{Attrs, arg_effect, boundary, fs_full_no_spawn, program_input_attrs};
use crate::models::{CommandModel, InvocationCtx, ModelCausalBinding};
use crate::value::unresolved_resource;
use crate::word::{Word, WordPart};
use effinterp_proto::{AttrValue, BoundaryClass, BoundaryReason, ProvenanceRef, ResourceExpr};
use std::borrow::Cow;

const VALUES: &[&str] = &[
    "--projectId",
    "--env",
    "--format",
    "--path",
    "--name",
    "--token",
    "--output-file",
    "--output",
    "--domain",
    "--profile",
    "--tags",
    "--template",
];

fn infisical_argv(argv: &[Word]) -> Cow<'_, [Word]> {
    let values = [VALUES, &["-e", "-f", "-o", "-t"]].concat();
    let args = scan_with_named_values(
        argv,
        &FlagSpec {
            allow_abbreviation: false,
            value_flags: &values,
            known_flags: &[],
        },
        false,
        true,
        &[],
        true,
    );
    let command = args
        .operands
        .first()
        .and_then(|(_, word)| word.as_literal());
    let mut normalized = Cow::Borrowed(argv);
    for flag in args.flags {
        let name = match (command, flag.name) {
            (Some("export"), "-e") => "--env",
            (Some("export"), "-f") => "--format",
            (Some("export"), "-o") => "--output-file",
            (Some("secrets"), "-o") => "--output",
            (_, "-t") => "--tags",
            _ => continue,
        };
        normalized.to_mut()[flag.index as usize] = if flag.value_index == Some(flag.index) {
            Word::new(
                std::iter::once(WordPart::Literal(format!("{name}=")))
                    .chain(flag.value.unwrap().parts)
                    .collect(),
            )
        } else {
            Word::literal(name)
        };
    }
    normalized
}

pub(super) struct Infisical;
impl CommandModel for Infisical {
    fn domains(&self) -> &'static [&'static str] {
        &["credential", "network", "process"]
    }

    fn id(&self) -> &'static str {
        "credential/infisical@v0"
    }
    fn command_names(&self) -> &'static [&'static str] {
        &["infisical"]
    }
    fn causal_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        let argv = infisical_argv(argv);
        let args = CredentialArgs::parse(&argv, VALUES);
        credential_read_output_bindings(
            args.verb(0) == Some("export")
                && args
                    .flag("--template")
                    .is_none_or(|word| word.as_literal() == Some(""))
                && args
                    .flag("--output-file")
                    .is_some_and(|word| word.as_literal() != Some("")),
        )
    }
    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
        fs_full_no_spawn(builder);
        let argv = infisical_argv(ctx.argv);
        let args = CredentialArgs::parse(&argv, VALUES);
        if ["--help", "-h"].iter().any(|flag| {
            args.flag(flag)
                .and_then(Word::as_literal)
                .and_then(parse_go_cli_bool)
                == Some(true)
        }) || args.verb(0) == Some("help")
        {
            return;
        }
        if args.verb(0) == Some("export")
            && let Some(template) = args
                .flag("--template")
                .filter(|word| word.as_literal() != Some(""))
        {
            // Rendering can select individual secrets or only literal text.
            // The template route prints to stdout before bulk export or file output.
            arg_effect(
                builder,
                ctx,
                node,
                0,
                "filesystem.read",
                ctx.resolve_fs_word(template),
                program_input_attrs(),
            );
            boundary(
                builder,
                node,
                BoundaryReason::MODEL_COVERAGE,
                BoundaryClass::Unresolved,
                &["credential", "network"],
                "Infisical template rendering selects its own credential inputs and prints to stdout",
            );
            return;
        }
        let project_env = join_credential_path(args.flag("--projectId"), args.flag("--env"));
        let store = join_credential_path(args.flag("--domain"), project_env.as_ref());
        let profile = args.flag("--profile").map(|word| {
            Word::new(
                std::iter::once(WordPart::Literal("profile=".into()))
                    .chain(word.parts.iter().cloned())
                    .collect(),
            )
        });
        let store = join_credential_path(profile.as_ref(), store.as_ref());
        // Secrets and folders live under a folder path; the root adds nothing.
        let folder = args.flag("--path").map(|path| {
            path.as_literal().map_or_else(
                || path.clone(),
                |path| Word::literal(path.trim_matches('/')),
            )
        });
        let folder = folder.filter(|path| path.as_literal() != Some(""));
        let in_folder = |name: &Word| {
            folder.as_ref().map_or_else(
                || name.clone(),
                |folder| join_credential_path(Some(folder), Some(name)).unwrap(),
            )
        };
        let mut attrs = Attrs::new();
        args.attr(&mut attrs, "tags", &["--tags"]);
        let mut request_exact = false;
        let (operation, targets) = match (args.verb(0), args.verb(1), args.verb(2)) {
            // Listing a folder's secrets prints their values.
            (Some("export"), _, _) | (Some("secrets"), None, _) => (
                CREDENTIAL_READ,
                vec![credential_resource(
                    "infisical",
                    store.as_ref(),
                    folder.as_ref(),
                )],
            ),
            (Some("secrets"), Some("folders"), Some("delete")) => {
                // Commit history retains deleted folders and secrets for restoration.
                mark_credential_delete_recoverable(&mut attrs);
                (
                    CREDENTIAL_DELETE,
                    vec![named_credential_resource(
                        "infisical",
                        store.as_ref(),
                        args.flag("--name").map(in_folder).as_ref(),
                    )],
                )
            }
            (Some("secrets"), Some(verb @ ("get" | "set" | "delete")), _) => {
                let operation = match verb {
                    "get" => CREDENTIAL_READ,
                    "set" => CREDENTIAL_WRITE,
                    _ => CREDENTIAL_DELETE,
                };
                if verb == "delete" {
                    mark_credential_delete_recoverable(&mut attrs);
                }
                (
                    operation,
                    named_secret_targets(
                        "infisical",
                        store.as_ref(),
                        &args.operands[2..].iter().map(in_folder).collect::<Vec<_>>(),
                        verb == "set",
                        false,
                    ),
                )
            }
            _ => {
                credential_unmodeled_subcommand(builder, node);
                return;
            }
        };
        if operation == CREDENTIAL_READ {
            attrs.insert("mode".into(), AttrValue::String("value".into()));
            attrs.insert("workflow".into(), AttrValue::String("ordinary".into()));
            attrs.insert("purpose".into(), AttrValue::String("explicit".into()));
            attrs.insert(
                "selector".into(),
                AttrValue::String(
                    if args.verb(1).is_none() {
                        "store"
                    } else {
                        "secret_name"
                    }
                    .into(),
                ),
            );
            let output = if args.verb(0) == Some("export") {
                args.flag("--output-file")
                    .filter(|word| word.as_literal() != Some(""))
            } else {
                None
            };
            attrs.insert(
                "output".into(),
                AttrValue::String(if output.is_some() { "file" } else { "stdout" }.into()),
            );
            if let Some(output) = output {
                // Export also accepts directories; without filesystem evidence the
                // destination may be a file inside the named directory.
                arg_effect(
                    builder,
                    ctx,
                    node,
                    0,
                    "filesystem.write",
                    unresolved_resource("filesystem"),
                    Attrs::new(),
                );
                if let Some(path) = output.as_literal() {
                    attrs.insert("output_path".into(), AttrValue::String(path.into()));
                }
            }
            args.attr(&mut attrs, "format", &["--format", "--output"]);
            if args.flag("--plain").and_then(Word::as_literal) == Some("true") {
                attrs.insert("format".into(), AttrValue::String("plain".into()));
            }
        }
        // Infisical addresses a secret by project, environment and folder path.
        let exact = match (args.verb(0), args.verb(1), args.verb(2)) {
            (Some("export" | "secrets"), None, _) => args.operands.len() == 1,
            (Some("secrets"), Some("folders"), Some("delete")) => args.operands.len() == 3,
            (Some("secrets"), Some("get" | "delete"), _) => true,
            _ => false,
        };
        if exact
            && (args.flag("--output-file").is_none() || args.verb(0) == Some("export"))
            && args.flag("--output").is_none_or(|word| {
                args.verb(0) == Some("secrets")
                    && (operation != CREDENTIAL_READ
                        || matches!(word.as_literal(), Some("json" | "yaml" | "dotenv")))
            })
            && args.flag("--projectId").is_some()
            && args.flag("--env").is_some()
            && stated_credential_args(
                builder,
                node,
                &argv,
                VALUES,
                if args.verb(1) == Some("get") {
                    &["--plain", "--silent"]
                } else {
                    &[]
                },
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
