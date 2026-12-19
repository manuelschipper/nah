use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain,
    ProvenanceRef, ResourceExpr, ResourceIdentity,
};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::args::{FlagSpec, Scanned, scan};
use crate::models::common::{Attrs, arg_effect, boundary, fs_arg_effect};
use crate::value::unresolved_resource;
use crate::word::{Word, WordPart};

/// Docker login reads and writes client configuration even when the password arrives on stdin.
pub(super) fn model_docker_login(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
) {
    let Some(parsed) = stdin_credential_login(ctx.argv) else {
        boundary(
            builder,
            node,
            BoundaryReason::UNRECOGNIZED_ARGUMENTS,
            BoundaryClass::Unmodeled,
            &["credential", "network"],
            "docker login requires reviewed --password-stdin options",
        );
        return;
    };
    builder.declare_coverage(Domain::new("credential"), CoverageLevel::Full);
    builder.declare_coverage(Domain::new("network"), CoverageLevel::Full);
    let host = parsed.operands.get(1).map_or_else(
        || crate::value::url_endpoint_resource("https://index.docker.io"),
        |(_, word)| {
            word.as_literal().map_or_else(
                || unresolved_resource("network"),
                |host| {
                    if host.contains("://") {
                        crate::value::url_endpoint_resource(host)
                    } else {
                        crate::value::url_endpoint_resource(&format!("https://{host}"))
                    }
                },
            )
        },
    );
    let mut upload_attributes = Attrs::new();
    if !parsed.has(&["--host", "-H", "--context", "-c"])
        && parsed.operands.get(1).is_some_and(|(_, word)| {
            word.as_literal().is_some_and(|url| {
                let authority = url
                    .strip_prefix("https://")
                    .unwrap_or(url)
                    .trim_end_matches('/');
                !authority.is_empty()
                    && authority
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
            })
        })
    {
        let mut default_connection = true;
        for name in ["DOCKER_HOST", "DOCKER_CONTEXT"] {
            arg_effect(
                builder,
                ctx,
                node,
                parsed.operands[0].0,
                "environment.read",
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::EnvironmentVariable { name: name.into() },
                },
                Attrs::new(),
            );
            default_connection &= ctx.environment_value(name).is_none_or(
                |value| matches!(value, ResourceExpr::Literal { value } if value.is_empty()),
            );
        }
        if default_connection {
            upload_attributes.insert("authentication_stdin".into(), AttrValue::Bool(true));
        }
    }
    arg_effect(
        builder,
        ctx,
        node,
        parsed.operands[0].0,
        "network.upload",
        host,
        upload_attributes,
    );
    arg_effect(
        builder,
        ctx,
        node,
        parsed.operands[0].0,
        "credential.write",
        unresolved_resource("credential"),
        Attrs::from([
            ("input".into(), AttrValue::String("stdin".into())),
            ("output".into(), AttrValue::String("none".into())),
        ]),
    );
    let directory = match parsed.value_of(&["--config"]) {
        Some(directory) => directory.clone(),
        None => {
            for name in ["DOCKER_CONFIG", "HOME"] {
                arg_effect(
                    builder,
                    ctx,
                    node,
                    parsed.operands[0].0,
                    "environment.read",
                    ResourceExpr::Concrete {
                        identity: ResourceIdentity::EnvironmentVariable { name: name.into() },
                    },
                    Attrs::new(),
                );
            }
            ctx.environment_value("DOCKER_CONFIG")
                .filter(
                    |value| !matches!(value, ResourceExpr::Literal { value } if value.is_empty()),
                )
                .map(|value| Word::new(vec![WordPart::Value(value)]))
                .unwrap_or_else(|| {
                    Word::new(vec![
                        WordPart::Value(ctx.environment_value("HOME").unwrap_or_else(|| {
                            ResourceExpr::Environment {
                                name: "HOME".into(),
                            }
                        })),
                        WordPart::Literal("/.docker".into()),
                    ])
                })
        }
    };
    let config = crate::paths::resolve_fs_word_with_cwd(
        &Word::literal("config.json"),
        Some(ctx.resolve_fs_word(&directory)),
    );
    for operation in ["filesystem.read", "filesystem.write"] {
        fs_arg_effect(
            builder,
            ctx,
            node,
            parsed.operands[0].0,
            &directory,
            operation,
            config.clone(),
            Attrs::from([(
                "access_purpose".into(),
                AttrValue::String("implicit_authentication".into()),
            )]),
        );
    }
    // Docker may run docker-credential-<configured store> with its
    // output captured. Its selection and effects depend on client config
    // and platform defaults, which this model has not read.
    arg_effect(
        builder,
        ctx,
        node,
        parsed.operands[0].0,
        "process.exec",
        unresolved_resource("process"),
        Attrs::from([(
            "credential_helper".into(),
            AttrValue::String("store".into()),
        )]),
    );
    builder.boundary_with_coverage(
        Boundary {
            reason: BoundaryReason::ENVIRONMENT_CONFIGURATION,
            class: BoundaryClass::Unmodeled,
            scope: BoundaryScope::Environment,
            affected_resource: Some(config),
            callee: None,
            domains: crate::builder::KNOWN_DOMAINS.iter().map(|domain| Domain::new(*domain)).collect(),
            provenance: vec![node],
            limit: None,
            detail: Some("Docker credential helper selection and effects depend on client configuration and platform defaults".into()),
        },
        CoverageLevel::Partial,
    );
}

/// Only a fully read login can establish that its stdin is a credential and
/// is never printed. Other forms retain the invocation boundary.
pub(super) fn stdin_credential_login(argv: &[Word]) -> Option<Scanned<'_>> {
    // `causal_bindings` sees only argv, so both readers judge a spelled path
    // by the POSIX program directories, without the host's own additions.
    if argv.first().and_then(|word| {
        crate::exec::dispatch_program_name(word, effinterp_proto::OsDialect::Unknown)
    }) != Some("docker")
    {
        return None;
    }
    let parsed = scan(
        argv,
        &FlagSpec {
            allow_abbreviation: false,
            value_flags: &[
                "--username",
                "-u",
                "--config",
                "--context",
                "-c",
                "--host",
                "-H",
            ],
            known_flags: &["--password-stdin"],
        },
    );
    (parsed.operands.first()?.1.as_literal() == Some("login")
        && parsed.operands.len() <= 2
        && parsed
            .flags
            .iter()
            .rev()
            .find(|flag| flag.name == "--password-stdin")
            .is_some_and(|flag| {
                argv[flag.index as usize]
                    .as_literal()
                    .and_then(|word| word.split_once('='))
                    .is_none_or(|(_, value)| {
                        matches!(value, "1" | "t" | "T" | "true" | "TRUE" | "True")
                    })
            })
        && parsed.unknown_flags.is_empty()
        && parsed
            .flags
            .iter()
            .all(|flag| flag.name == "--password-stdin" || flag.value.is_some()))
    .then_some(parsed)
}
