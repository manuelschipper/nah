//! Authentication commands whose selected output carries the CLI's own credentials.

use super::CREDENTIAL_READ;
use super::aws_credential_options::{
    AWS_PRINTING_FORMATS, aws_adjacent_list_len, aws_credential_scope,
};
use super::az_keyvault::AZ_PRINTING_FORMATS;
use super::credential_cli_args::{
    CredentialArgs, credential_request_args, credential_request_args_matching,
    strict_credential_args_with_symbolic,
};
use super::credential_effects::emit_store_effects;
use super::credential_read_output::credential_output_prints;
use super::credential_resource::credential_resource;
use super::gcloud_format::gcloud_format_selects;
use super::jmespath::{JmespathValuePathStep, jmespath_query_prints};
use crate::{
    builder::PlanBuilder,
    models::{
        InvocationCtx,
        common::{Attrs, arg_effect},
    },
    word::{Word, WordPart},
};
use effinterp_proto::{AttrValue, ProvenanceRef, ResourceExpr, ResourceIdentity};
use std::borrow::Cow;

#[derive(Clone, Copy)]
pub(in crate::models) enum CloudAuth {
    AwsConfigure,
    AwsSts,
    AzAccount,
    GcloudAccess,
    GcloudIdentity,
}

const AWS_GLOBAL_VALUES: &[&str] = &[
    "--profile",
    "--region",
    "--endpoint-url",
    "--query",
    "--output",
    "--ca-bundle",
    "--color",
    "--cli-connect-timeout",
    "--cli-read-timeout",
    "--cli-binary-format",
    "--cli-error-format",
];
const AWS_GLOBAL_SWITCHES: &[&str] = &[
    "--no-cli-pager",
    "--debug",
    "--no-verify-ssl",
    "--no-paginate",
    "--no-sign-request",
    "--no-cli-auto-prompt",
    "--cli-auto-prompt",
];
const GCP_GLOBAL_VALUES: &[&str] = &[
    "--account",
    "--configuration",
    "--impersonate-service-account",
    "--project",
    "--billing-project",
    "--format",
    "--verbosity",
];
const AZ_VALUES: &[&str] = &[
    "--subscription",
    "--name",
    "-n",
    "-s",
    "--tenant",
    "-t",
    "--resource",
    "--resource-type",
    "--scope",
    "--query",
    "--output",
    "-o",
    "--change-reference",
];

// Azure's argparse accepts attached shorthand values, including -onone.
fn az_account_args(argv: &[Word]) -> Cow<'_, [Word]> {
    let mut normalized = Cow::Borrowed(argv);
    for (index, word) in argv.iter().enumerate().skip(1) {
        let head = word.literal_prefix();
        if head == "--" {
            break;
        }
        if let Some(name) = ["-o", "-n", "-s", "-t"].into_iter().find(|name| {
            head.strip_prefix(name)
                .is_some_and(|rest| !rest.is_empty() && !rest.starts_with('='))
        }) {
            let value = crate::models::args::strip_literal_prefix(word, name.len());
            normalized.to_mut()[index] = Word::new(
                std::iter::once(WordPart::Literal(format!("{name}=")))
                    .chain(value.parts)
                    .collect(),
            );
        }
    }
    normalized
}

impl CloudAuth {
    pub(in crate::models) fn find(tool: &str, argv: &[Word]) -> Option<Self> {
        let globals = match tool {
            "aws" => AWS_GLOBAL_VALUES,
            "az" => AZ_VALUES,
            "gcloud" => GCP_GLOBAL_VALUES,
            _ => return None,
        };
        if !argv.iter().skip(1).any(|word| {
            matches!(
                word.as_literal(),
                Some(
                    "get"
                        | "get-session-token"
                        | "get-access-token"
                        | "print-access-token"
                        | "print-identity-token"
                )
            )
        }) {
            return None;
        }
        let normalized = if tool == "az" {
            az_account_args(argv)
        } else {
            Cow::Borrowed(argv)
        };
        let args = CredentialArgs::parse(&normalized, globals);
        let group = usize::from(tool == "gcloud" && matches!(args.verb(0), Some("alpha" | "beta")));
        match (tool, args.verb(group)?, args.verb(group + 1)?) {
            ("aws", "configure", "get") => Some(Self::AwsConfigure),
            ("aws", "sts", "get-session-token") => Some(Self::AwsSts),
            ("az", "account", "get-access-token") => Some(Self::AzAccount),
            ("gcloud", "auth", "print-access-token") => Some(Self::GcloudAccess),
            ("gcloud", "auth", "print-identity-token") => Some(Self::GcloudIdentity),
            _ => None,
        }
    }

    pub(in crate::models) fn apply(
        self,
        builder: &mut PlanBuilder,
        ctx: &InvocationCtx,
        node: ProvenanceRef,
    ) -> bool {
        let argv = if matches!(self, Self::AzAccount) {
            az_account_args(ctx.argv)
        } else {
            Cow::Borrowed(ctx.argv)
        };
        let argv = argv.as_ref();
        let (values, switches, words): (Vec<&str>, &[&str], _) = match self {
            Self::AwsConfigure => (AWS_GLOBAL_VALUES.to_vec(), AWS_GLOBAL_SWITCHES, 3..=3),
            Self::AwsSts => (
                [
                    AWS_GLOBAL_VALUES,
                    &["--duration-seconds", "--serial-number", "--token-code"],
                ]
                .concat(),
                AWS_GLOBAL_SWITCHES,
                2..=2,
            ),
            Self::AzAccount => (
                AZ_VALUES.to_vec(),
                &[
                    "--only-show-errors",
                    "--debug",
                    "--verbose",
                    "--acquire-policy-token",
                ],
                2..=2,
            ),
            Self::GcloudAccess | Self::GcloudIdentity => {
                let mut values = GCP_GLOBAL_VALUES.to_vec();
                let switches: &[&str] = if matches!(self, Self::GcloudIdentity) {
                    values.extend(["--audiences", "--token-format"]);
                    &[
                        "--include-email",
                        "--include-license",
                        "--quiet",
                        "-q",
                        "--user-output-enabled",
                        "--no-user-output-enabled",
                    ]
                } else {
                    values.push("--lifetime");
                    &[
                        "--quiet",
                        "-q",
                        "--user-output-enabled",
                        "--no-user-output-enabled",
                    ]
                };
                (values, switches, 2..=3)
            }
        };
        let args = CredentialArgs::parse(argv, &values);
        if args.flag("--help").is_some()
            || args.flag("-h").is_some()
            || matches!(self, Self::AwsConfigure | Self::AwsSts) && args.verb(2) == Some("help")
        {
            return true;
        }
        let gcloud = matches!(self, Self::GcloudAccess | Self::GcloudIdentity);
        let track = usize::from(gcloud && matches!(args.verb(0), Some("alpha" | "beta")));
        // Azure consumes a space-separated list after --scope.
        let extra_scopes = if matches!(self, Self::AzAccount) {
            aws_adjacent_list_len(argv, "--scope").saturating_sub(1)
        } else {
            0
        };
        let allow_symbolic = |flag: Option<&str>, word: &Word| match self {
            Self::AwsConfigure | Self::AwsSts => flag == Some("--profile"),
            Self::AzAccount => {
                matches!(
                    flag,
                    Some("--subscription" | "--name" | "-n" | "-s" | "--tenant" | "-t")
                )
            }
            Self::GcloudAccess | Self::GcloudIdentity => match flag {
                Some("--account" | "--configuration" | "--impersonate-service-account") => true,
                // A nonempty literal prefix distinguishes an account operand
                // from a word that might expand into an output control.
                None => !word.literal_prefix().is_empty(),
                _ => false,
            },
        };
        let stated = if gcloud {
            use crate::models::cloud::GCLOUD_COMMON_VALUES;
            let accepted_values = &[GCLOUD_COMMON_VALUES, &values, &["--flags-file"]].concat();
            credential_request_args_matching(
                builder,
                node,
                argv,
                accepted_values,
                switches,
                |name| {
                    name.starts_with("--")
                        && !accepted_values
                            .iter()
                            .chain(switches)
                            .chain(["--help", "--version", "--log-http", "--no-log-http"].iter())
                            .any(|known| known.starts_with(name))
                },
            )
        } else {
            // An abbreviated option can change the output or the request.
            let request_controls = [
                "--cli-input-json",
                "--cli-input-yaml",
                "--generate-cli-skeleton",
            ];
            if argv
                .iter()
                .skip(1)
                .filter_map(Word::as_literal)
                .any(|text| {
                    let name = text.split('=').next().unwrap();
                    name.starts_with("--")
                        && name.len() > 2
                        && !values.contains(&name)
                        && !switches.contains(&name)
                        && values
                            .iter()
                            .chain(switches)
                            .chain(&request_controls)
                            .any(|known| *known != name && known.starts_with(name))
                })
                || args.flag("--generate-cli-skeleton").is_some()
            {
                return false;
            }
            credential_request_args(builder, node, argv, &values, switches)
        };
        if !strict_credential_args_with_symbolic(&stated, &values, switches, &[], allow_symbolic)
            || !args
                .operands
                .len()
                .checked_sub(track + extra_scopes)
                .is_some_and(|count| words.contains(&count))
        {
            return false;
        }
        let allowed = |names: &[&str], choices: &[&str]| {
            credential_output_prints(&args, names, |value| choices.contains(&value))
        };
        let query = |path: &[JmespathValuePathStep]| {
            credential_output_prints(&args, &["--query"], |q| {
                q.trim() == "@" || jmespath_query_prints(q, path)
            })
        };
        let aws_sts_store = aws_credential_scope(&args);
        let (provider, store, path) = match self {
            Self::AwsConfigure => {
                // Configure get writes the selected string itself. The global
                // formatter and JMESPath query apply to service responses.
                let key = args.operands[2].as_literal().unwrap();
                if !matches!(
                    key.rsplit('.').next(),
                    Some("aws_secret_access_key" | "aws_session_token")
                ) || !credential_output_prints(&args, &["--output"], |value| {
                    value == "off" || AWS_PRINTING_FORMATS.contains(&value)
                }) {
                    return true;
                }
                for (variable, default) in [
                    ("AWS_SHARED_CREDENTIALS_FILE", ".aws/credentials"),
                    ("AWS_CONFIG_FILE", ".aws/config"),
                ] {
                    let configured = config_environment(builder, ctx, node, variable);
                    let file = configured.map_or_else(
                        || home_config(builder, ctx, node, default),
                        |value| ctx.resolve_fs_word(&Word::new(vec![WordPart::Value(value)])),
                    );
                    config_read(builder, ctx, node, file);
                }
                (
                    "aws-configure",
                    args.flag("--profile"),
                    Some(&args.operands[2]),
                )
            }
            Self::AwsSts => {
                if args.flag("--no-sign-request").is_some() {
                    // STS requires a signed request before it can issue credentials.
                    return emit_store_effects(
                        builder,
                        ctx,
                        node,
                        CREDENTIAL_READ,
                        Vec::new(),
                        Attrs::new(),
                        false,
                        true,
                    );
                }
                if !allowed(&["--output"], AWS_PRINTING_FORMATS)
                    || !credential_output_prints(&args, &["--duration-seconds"], |text| {
                        text.parse::<u32>()
                            .is_ok_and(|n| (900..=129_600).contains(&n))
                    })
                    || !credential_output_prints(&args, &["--token-code"], |text| {
                        text.len() == 6 && text.bytes().all(|byte| byte.is_ascii_digit())
                    })
                    || !["SecretAccessKey", "SessionToken"].into_iter().any(|key| {
                        query(&[
                            JmespathValuePathStep::Key("Credentials"),
                            JmespathValuePathStep::Key(key),
                        ])
                    })
                {
                    return false;
                }
                ("aws-sts", aws_sts_store.as_ref(), None)
            }
            Self::AzAccount => {
                if !allowed(&["--output", "-o"], AZ_PRINTING_FORMATS)
                    || !allowed(
                        &["--resource-type"],
                        &[
                            "aad-graph",
                            "arm",
                            "batch",
                            "data-lake",
                            "media",
                            "ms-graph",
                            "oss-rdbms",
                        ],
                    )
                    || !query(&[JmespathValuePathStep::Key("accessToken")])
                    || args
                        .flags
                        .values()
                        .any(|word| word.literal_prefix().starts_with('@'))
                {
                    return false;
                }
                let selected = |aliases: &[&str]| {
                    argv.iter().rev().find_map(|word| {
                        let option = word.literal_prefix().split('=').next()?;
                        aliases
                            .contains(&option)
                            .then(|| args.flag(option))
                            .flatten()
                    })
                };
                (
                    "az-account",
                    selected(&["--subscription", "-s", "--name", "-n"]),
                    selected(&["--tenant", "-t"]),
                )
            }
            Self::GcloudAccess | Self::GcloudIdentity => {
                let key = if matches!(self, Self::GcloudAccess) {
                    "token"
                } else {
                    "id_token"
                };
                if args.flag("--no-user-output-enabled").is_some()
                    || !credential_output_prints(&args, &["--format"], |format| {
                        gcloud_format_selects(format, |selected| selected == key)
                    })
                    || !allowed(&["--token-format"], &["standard", "full"])
                    || args.flag("--lifetime").is_some()
                        && args.flag("--impersonate-service-account").is_none()
                {
                    return false;
                }
                (
                    "gcloud-auth",
                    args.flag("--configuration"),
                    args.flag("--impersonate-service-account")
                        .or_else(|| args.operands.get(track + 2))
                        .or_else(|| args.flag("--account")),
                )
            }
        };
        let identity = matches!(self, Self::GcloudIdentity);
        read(
            builder,
            ctx,
            node,
            credential_resource(
                provider,
                store.filter(|word| word.as_literal().is_some()),
                path.filter(|word| word.as_literal().is_some()),
            ),
            !matches!(self, Self::AwsConfigure),
            identity.then_some("identity_token"),
            args.flag("--audiences")
                .filter(|_| identity)
                .and_then(Word::as_literal),
        )
    }
}

pub(in crate::models) fn read(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
    target: ResourceExpr,
    network: bool,
    credential_kind: Option<&str>,
    audience: Option<&str>,
) -> bool {
    let mut attrs = Attrs::from([
        ("mode".into(), AttrValue::String("value".into())),
        ("purpose".into(), AttrValue::String("explicit".into())),
        ("output".into(), AttrValue::String("stdout".into())),
    ]);
    if let Some(kind) = credential_kind {
        attrs.insert("credential_kind".into(), AttrValue::String(kind.into()));
    }
    if let Some(audience) = audience
        && let Some(authority) = audience
            .strip_prefix("https://")
            .and_then(|rest| rest.split('/').next())
        && authority
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
        && !audience.contains([',', '\\', '\r', '\n'])
        && let Some(ResourceIdentity::NetworkEndpoint { host, .. }) =
            crate::value::parse_url_endpoint(audience)
        && (authority == host || authority.strip_suffix(":443") == Some(host.as_str()))
    {
        attrs.insert("audience_host".into(), AttrValue::String(host));
    }
    emit_store_effects(
        builder,
        ctx,
        node,
        CREDENTIAL_READ,
        vec![target],
        attrs,
        true,
        network,
    )
}

pub(in crate::models) fn config_environment(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
    name: &str,
) -> Option<ResourceExpr> {
    arg_effect(
        builder,
        ctx,
        node,
        0,
        "environment.read",
        ResourceExpr::Concrete {
            identity: ResourceIdentity::EnvironmentVariable { name: name.into() },
        },
        Attrs::new(),
    );
    ctx.environment_value(name)
}

pub(in crate::models) fn home_config(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
    relative: &str,
) -> ResourceExpr {
    let home = if ctx.os_dialect(builder) == effinterp_proto::OsDialect::Windows {
        "USERPROFILE"
    } else {
        "HOME"
    };
    let home = config_environment(builder, ctx, node, home)
        .unwrap_or_else(|| ResourceExpr::Environment { name: home.into() });
    crate::paths::resolve_fs_word_with_cwd(
        &Word::literal(relative),
        Some(ctx.resolve_fs_word(&Word::new(vec![WordPart::Value(home)]))),
    )
}

pub(in crate::models) fn config_read(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
    config: ResourceExpr,
) {
    arg_effect(
        builder,
        ctx,
        node,
        0,
        "filesystem.read",
        config,
        Attrs::new(),
    );
}
