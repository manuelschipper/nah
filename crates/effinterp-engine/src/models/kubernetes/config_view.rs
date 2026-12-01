use effinterp_proto::{
    BoundaryClass, BoundaryReason, OsDialect, ProvenanceRef, ResourceExpr, ResourceIdentity,
};

use crate::{
    builder::PlanBuilder,
    models::{
        InvocationCtx,
        args::{FlagSpec, pflag_bool, scan_pflag},
        common::{boundary, unrecognized_arguments_boundary},
        credential::client_output::{config_environment, config_read, home_config, read},
    },
    value::unresolved_resource,
    word::Word,
};

const VIEW_FLAGS: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: false,
    value_flags: &[
        "--kubeconfig",
        "--context",
        "--cluster",
        "--user",
        "--namespace",
        "-n",
        "--output",
        "-o",
        "--template",
    ],
    known_flags: &[
        "--raw",
        "--flatten",
        "--minify",
        "--merge",
        "--help",
        "-h",
        "--allow-missing-template-keys",
        "--show-managed-fields",
    ],
};

pub(super) fn apply(builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) -> bool {
    if !ctx
        .argv
        .iter()
        .skip(1)
        .any(|word| word.as_literal() == Some("config"))
    {
        return false;
    }
    let args = scan_pflag(ctx.argv, &VIEW_FLAGS);
    if !matches!(args.operands.as_slice(), [(_, group), (_, verb), ..]
        if group.as_literal() == Some("config") && verb.as_literal() == Some("view"))
    {
        return false;
    }
    let enabled = |names: &[&str], default| {
        args.flags
            .iter()
            .rev()
            .find(|flag| names.contains(&flag.name))
            .and_then(|flag| pflag_bool(flag.value.as_ref()))
            .unwrap_or(default)
    };
    if enabled(&["--help", "-h"], false) {
        return true;
    }
    let mut rejected = args.pflag_rejections(&["--help", "-h"]);
    rejected.extend_from_slice(&args.unknown_flags);
    if !rejected.is_empty() {
        unrecognized_arguments_boundary(builder, node, &["credential", "filesystem"], &rejected);
        builder.argument_rejection(node, "kubectl config view may reject these options");
    }
    if args
        .unknown_flags
        .iter()
        .any(|(index, _)| ctx.argv[*index as usize].as_literal().is_none())
        || args.operands.len() != 2
        || args.flags.iter().any(|flag| {
            if VIEW_FLAGS.known_flags.contains(&flag.name) {
                !matches!(flag.name, "--help" | "-h") && pflag_bool(flag.value.as_ref()).is_none()
            } else {
                flag.value.as_ref().is_none_or(|value| {
                    value
                        .as_literal()
                        .is_some_and(|value| value.starts_with('-'))
                })
            }
        })
    {
        boundary(
            builder,
            node,
            BoundaryReason::UNRECOGNIZED_ARGUMENTS,
            BoundaryClass::Unmodeled,
            &["credential", "filesystem"],
            "unread kubectl config view arguments",
        );
        return true;
    }
    let explicit = args
        .value_of(&["--kubeconfig"])
        .filter(|word| word.as_literal() != Some(""));
    let flatten = enabled(&["--flatten"], false);
    if (!enabled(&["--raw"], false) && !flatten)
        || (!enabled(&["--merge"], true) && explicit.is_none())
    {
        return true;
    }
    match prints_credentials(
        args.value_of(&["--output", "-o"]),
        args.value_of(&["--template"]),
        enabled(&["--allow-missing-template-keys"], true),
    ) {
        Some(true) => {}
        Some(false) => return true,
        None => {
            boundary(
                builder,
                node,
                BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                BoundaryClass::Unmodeled,
                &["credential", "filesystem"],
                "unread kubectl config view output",
            );
            return true;
        }
    }

    let files = if let Some(file) = explicit {
        vec![ctx.resolve_fs_word(file)]
    } else {
        match config_environment(builder, ctx, node, "KUBECONFIG") {
            Some(ResourceExpr::Literal { value }) if !value.is_empty() => {
                let separator = if ctx.os_dialect(builder) == OsDialect::Windows {
                    ';'
                } else {
                    ':'
                };
                value
                    .split(separator)
                    .filter(|path| !path.is_empty())
                    .map(|path| ctx.resolve_fs_word(&Word::literal(path)))
                    .collect()
            }
            None | Some(ResourceExpr::Literal { .. }) => {
                vec![home_config(builder, ctx, node, ".kube/config")]
            }
            Some(_) => vec![unresolved_resource("filesystem")],
        }
    };
    let store = match files.as_slice() {
        [] => return true,
        [
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            },
        ] => Some(path.clone()),
        _ => None,
    };
    for file in files {
        config_read(builder, ctx, node, file);
    }
    if flatten {
        boundary(
            builder,
            node,
            BoundaryReason::INPUT_DETERMINED_ARGUMENTS,
            BoundaryClass::Unresolved,
            &["filesystem"],
            "kubectl config view --flatten reads certificate and key paths supplied by kubeconfig",
        );
    }
    read(
        builder,
        ctx,
        node,
        ResourceExpr::Concrete {
            identity: ResourceIdentity::CredentialStore {
                provider: "kubeconfig".into(),
                store,
                path: None,
            },
        },
        false,
        None,
        None,
    );
    true
}

/// Whole-file printers and single JSONPaths into the kubeconfig's user data.
/// A projection through an unread template cannot certify a credential read.
fn prints_credentials(
    output: Option<&Word>,
    template: Option<&Word>,
    allow_missing_keys: bool,
) -> Option<bool> {
    let template = match template {
        Some(template) => Some(template.as_literal()?).filter(|text| !text.is_empty()),
        None => None,
    };
    let format = match output {
        Some(word) => word.as_literal()?,
        None if template.is_none() => return Some(true),
        None => "go-template",
    };
    let (format, inline) = format
        .split_once('=')
        .map_or((format, None), |(fmt, text)| (fmt, Some(text)));
    if inline.is_none() {
        match format.to_ascii_lowercase().as_str() {
            "json" | "yaml" | "kyaml" => return Some(true),
            "name" => return Some(false),
            _ => {}
        }
    }
    // An inline argument is parsed only when the separate template is empty.
    let text = match (inline, template) {
        (Some(_), Some(_)) => return None,
        (inline, template) => inline.or(template)?,
    }
    .trim();
    if matches!(format, "go-template" | "template") && matches!(text, "{{.}}" | "{{.users}}") {
        return Some(true);
    }
    if !matches!(format, "jsonpath" | "jsonpath-as-json") {
        return None;
    }
    let field = text.strip_prefix('{')?.strip_suffix('}')?.trim();
    match field {
        "." | "@" | "$" | ".users" => return Some(true),
        ".current-context" | ".clusters" | ".contexts" | ".kind" | ".apiVersion"
            if allow_missing_keys =>
        {
            return Some(false);
        }
        _ => {}
    }
    let (index, tail) = field.strip_prefix(".users[")?.split_once(']')?;
    if index != "*" && index.parse::<usize>().is_err() && !named_user_filter(index) {
        return None;
    }
    match tail {
        ""
        | ".user"
        | ".user.token"
        | ".user.password"
        | ".user.client-key-data"
        | ".user.auth-provider"
        | ".user.auth-provider.config" => Some(true),
        ".name" | ".user.username" | ".user.client-key" | ".user.client-certificate-data"
            if index == "*" && allow_missing_keys =>
        {
            Some(false)
        }
        _ => None,
    }
}

fn named_user_filter(index: &str) -> bool {
    let Some((field, name)) = index
        .strip_prefix("?(")
        .and_then(|text| text.strip_suffix(')'))
        .and_then(|text| text.split_once("=="))
    else {
        return false;
    };
    let name = name.trim();
    matches!(field.trim(), "@.name" | ".name")
        && ['"', '\''].into_iter().any(|quote| {
            name.strip_prefix(quote)
                .and_then(|name| name.strip_suffix(quote))
                .is_some_and(|name| !name.contains([quote, '\\']))
        })
}
