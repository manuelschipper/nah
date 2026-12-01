//! gcloud Secret Manager leaves version destruction recovery to the server-side policy.

use super::credential_cli_args::{CredentialArgs, stated_credential_args};
use super::credential_effects::{
    credential_flag_attr, credential_unmodeled_subcommand, emit_credential_effects,
    emit_credential_metadata_read,
};
use super::credential_read_output::credential_output_prints;
use super::credential_resource::named_credential_resource;
use super::gcloud_format::gcloud_format_selects;
use super::{CREDENTIAL_DELETE, CREDENTIAL_READ, CREDENTIAL_WRITE};
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::Attrs;
use crate::word::Word;
use effinterp_proto::{AttrValue, ProvenanceRef};

const GCLOUD_OUTPUT_VALUES: &[&str] = &["--format", "--verbosity"];

/// The alpha and beta tracks share the same secret command grammar.
pub(crate) fn gcloud_secrets(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
) -> bool {
    let mut args = CredentialArgs::parse(
        ctx.argv,
        &[
            "--secret",
            "--project",
            "--account",
            "--configuration",
            "--data-file",
            "--etag",
            "--location",
            "--format",
            "--verbosity",
            "--out-file",
        ],
    );
    // The alpha and beta release tracks run the same secrets commands.
    let track = usize::from(matches!(args.verb(0), Some("alpha" | "beta")));
    if track == 1 {
        args.operands.remove(0);
    }
    let mut attrs = Attrs::new();
    let mut request_exact = false;
    let (operation, name) = match (args.verb(1), args.verb(2)) {
        (Some("create"), _) => (CREDENTIAL_WRITE, args.operands.get(2)),
        (Some("delete"), _) => {
            credential_flag_attr(&mut attrs, "destroy");
            (CREDENTIAL_DELETE, args.operands.get(2))
        }
        (Some("versions"), Some(verb @ ("access" | "add" | "destroy"))) => {
            let operation = match verb {
                "access" => CREDENTIAL_READ,
                "add" => CREDENTIAL_WRITE,
                _ => CREDENTIAL_DELETE,
            };
            // Version destruction is immediate unless the secret's
            // server-side delayed-destruction policy keeps the version
            // restorable for its TTL: that remote setting, not the
            // invocation, decides recovery.
            if verb == "destroy" {
                attrs.insert("deletion".into(), AttrValue::String("remote_policy".into()));
            }
            if verb == "access" {
                attrs.insert("mode".into(), AttrValue::String("value".into()));
                attrs.insert("workflow".into(), AttrValue::String("ordinary".into()));
                attrs.insert("purpose".into(), AttrValue::String("explicit".into()));
            }
            if let Some(version) = args.verb(3) {
                attrs.insert("version".into(), AttrValue::String(version.into()));
            }
            (operation, args.flag("--secret"))
        }
        _ => {
            // Listings and descriptions name secrets and versions and carry
            // no payload. A version listing names its secret as an operand.
            let (words, own): (_, &[&str]) = match (args.verb(1), args.verb(2)) {
                (Some("list"), None) => (
                    Some(2..=2),
                    &["--filter", "--limit", "--page-size", "--sort-by"],
                ),
                (Some("describe"), Some(_)) => (Some(3..=3), &[]),
                (Some("versions"), Some("list")) => (
                    Some(3..=4),
                    &[
                        "--secret",
                        "--filter",
                        "--limit",
                        "--page-size",
                        "--sort-by",
                    ],
                ),
                (Some("versions"), Some("describe")) => (Some(4..=4), &["--secret"]),
                _ => (None, &[]),
            };
            let covered = emit_credential_metadata_read(
                builder,
                ctx,
                node,
                words.map(|words| words.start() + track..=words.end() + track),
                &[
                    own,
                    &["--project", "--account", "--configuration", "--location"],
                    GCLOUD_OUTPUT_VALUES,
                ]
                .concat(),
                &["--quiet", "-q", "--uri"],
                true,
            );
            if !covered {
                credential_unmodeled_subcommand(builder, node);
            }
            return covered;
        }
    };
    let exact = match (args.verb(1), args.verb(2)) {
        // --etag deletes only the secret's current revision; --location names
        // a regional secret.
        (Some("delete"), Some(_)) => {
            args.operands.len() == 3
                && stated_credential_args(
                    builder,
                    node,
                    ctx.argv,
                    &[
                        "--project",
                        "--account",
                        "--configuration",
                        "--etag",
                        "--location",
                    ],
                    &["--quiet"],
                )
        }
        (Some("versions"), Some("access" | "destroy")) => {
            args.operands.len() == 4
                && args.flag("--secret").is_some()
                && args.verb(3).is_some_and(|version| {
                    (version == "latest" && operation == CREDENTIAL_READ)
                        || version.parse::<u64>().is_ok_and(|version| version > 0)
                })
                && stated_credential_args(
                    builder,
                    node,
                    ctx.argv,
                    &[
                        // `--out-file` is gcloud's; the read below is not
                        // exact with it.
                        &[
                            "--secret",
                            "--project",
                            "--account",
                            "--configuration",
                            "--out-file",
                        ][..],
                        GCLOUD_OUTPUT_VALUES,
                    ]
                    .concat(),
                    &["--quiet"],
                )
                && (operation != CREDENTIAL_READ
                    || args.flag("--out-file").is_none()
                        && args.flag("--no-user-output-enabled").is_none()
                        && args
                            .flag("--user-output-enabled")
                            .is_none_or(|flag| flag.as_literal() == Some("true"))
                        && credential_output_prints(&args, &["--format"], gcloud_format_prints))
        }
        _ => false,
    };
    let exact = exact
        && name.and_then(Word::as_literal).is_some_and(|text| {
            !text.is_empty()
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        });
    if exact {
        request_exact = true;
    } else if matches!(operation, CREDENTIAL_READ | CREDENTIAL_DELETE) {
        credential_unmodeled_subcommand(builder, node);
    }
    emit_credential_effects(
        builder,
        ctx,
        node,
        operation,
        vec![named_credential_resource(
            "gcloud",
            args.flag("--location"),
            name,
        )],
        attrs,
        request_exact,
    )
}

// A gcloud format is `printer[attributes](projection)`. It prints the accessed
// secret only when the printer writes the resource (`none` and `disable` write
// nothing) and, with a projection, one projected key selects the payload data
// or the `payload` object containing it. What follows a key's `:` (`label=`,
// `sort=`) only names or orders a column.
fn gcloud_format_prints(format: &str) -> bool {
    gcloud_format_selects(format, |key| {
        matches!(
            key,
            "payload" | "payload.data" | "payload.data.decode(base64)"
        )
    })
}
