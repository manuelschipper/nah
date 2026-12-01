//! Vault CLI exact requests require flags before the first operand and after the leaf command.

use super::credential_cli_args::{
    CredentialArgs, credential_request_args, stated_credential_args,
    strict_repeated_credential_args,
};
use super::credential_effects::{
    credential_flag_attr, credential_unmodeled_subcommand, emit_credential_effects,
    emit_credential_metadata_read, emit_store_effects, mark_credential_delete_recoverable,
};
use super::credential_read_output::credential_read_output_bindings;
use super::credential_resource::{
    credential_resource, credential_store_resource, named_credential_resource,
};
use super::vault_kv_destroy::{vault_kv_destroy_attrs, vault_kv_destroy_target};
use super::{CREDENTIAL_DELETE, CREDENTIAL_READ, CREDENTIAL_WRITE};
use crate::builder::PlanBuilder;
use crate::models::common::{Attrs, fs_full_no_spawn};
use crate::models::{CommandModel, InvocationCtx, ModelCausalBinding};
use crate::value::unresolved_resource;
use crate::word::Word;
use effinterp_proto::{AttrValue, ProvenanceRef, ResourceExpr};

pub(super) struct Vault;
impl CommandModel for Vault {
    fn domains(&self) -> &'static [&'static str] {
        &["credential", "network", "process"]
    }

    fn id(&self) -> &'static str {
        "credential/vault@v0"
    }
    fn command_names(&self) -> &'static [&'static str] {
        &["vault"]
    }
    fn causal_bindings(&self, _: &[Word]) -> Vec<ModelCausalBinding> {
        credential_read_output_bindings(false)
    }
    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
        fs_full_no_spawn(builder);
        let args = CredentialArgs::parse(
            ctx.argv,
            &[
                "-mount",
                "-version",
                "-versions",
                "-format",
                "-field",
                "-address",
                "-namespace",
            ],
        );
        // The HTTP flags belong to the leaf command's option prefix. They
        // print a request or its required policy before it is sent.
        let leaf = match (args.verb(0), args.verb(1), args.verb(2)) {
            (Some("kv"), Some("metadata"), Some(_)) => 3,
            (Some("kv" | "secrets"), Some(_), _) => 2,
            (Some("read" | "write" | "delete"), _, _) => 1,
            _ => 0,
        };
        if leaf > 0 && vault_request_preview(ctx.argv, leaf) {
            return;
        }
        // The generic verbs send one request to the path they name; a KV
        // destroy route there is the same request `vault kv` would send.
        if let Some(verb @ ("delete" | "write")) = args.verb(0)
            && let Some(path) = vault_request_path(&credential_request_args(
                builder,
                node,
                ctx.argv,
                &["-address", "-namespace"],
                &[],
            ))
            && let Some(target) = vault_kv_destroy_target(path, verb == "delete")
        {
            let delete = verb == "delete";
            emit_store_effects(
                builder,
                ctx,
                node,
                CREDENTIAL_DELETE,
                vec![target],
                vault_kv_destroy_attrs(delete),
                true,
                delete,
            );
            // A write keeps its ordinary effects: see `vault_kv_destroy_target`.
            if delete {
                return;
            }
        }
        let mut attrs = Attrs::new();
        let mut request_exact = false;
        args.attr(&mut attrs, "version", &["-version", "-versions"]);
        let (operation, position) = match (args.verb(0), args.verb(1), args.verb(2)) {
            (Some("kv"), Some("get"), _) => (CREDENTIAL_READ, 2),
            (Some("kv"), Some("put"), _) => (CREDENTIAL_WRITE, 2),
            (Some("kv"), Some("undelete"), _) => {
                credential_flag_attr(&mut attrs, "undelete");
                (CREDENTIAL_WRITE, 2)
            }
            (Some("kv"), Some("delete"), _) => {
                // The kv v2 engine marks the versions deleted and keeps the
                // payload until `kv destroy`; `kv undelete` restores it.
                mark_credential_delete_recoverable(&mut attrs);
                (CREDENTIAL_DELETE, 2)
            }
            (Some("kv"), Some("destroy"), _) => {
                credential_flag_attr(&mut attrs, "destroy");
                (CREDENTIAL_DELETE, 2)
            }
            (Some("kv"), Some("metadata"), Some("delete")) => {
                credential_flag_attr(&mut attrs, "destroy");
                attrs.insert("mode".into(), AttrValue::String("metadata".into()));
                (CREDENTIAL_DELETE, 3)
            }
            (Some("read"), _, _) => {
                attrs.insert("mode".into(), AttrValue::String("value".into()));
                attrs.insert("workflow".into(), AttrValue::String("ordinary".into()));
                attrs.insert("purpose".into(), AttrValue::String("explicit".into()));
                attrs.insert("selector".into(), AttrValue::String("path".into()));
                attrs.insert("output".into(), AttrValue::String("stdout".into()));
                args.attr(&mut attrs, "field", &["-field"]);
                args.attr(&mut attrs, "format", &["-format"]);
                (CREDENTIAL_READ, 1)
            }
            (Some("write"), _, _) => (CREDENTIAL_WRITE, 1),
            (Some("delete"), _, _) => (CREDENTIAL_DELETE, 1),
            (Some("secrets"), Some("disable"), _) => {
                credential_flag_attr(&mut attrs, "destroy");
                let mount = args.operands.get(2).map(|word| {
                    word.as_literal()
                        .map(|s| Word::literal(s.trim_end_matches('/')))
                        .unwrap_or_else(|| word.clone())
                });
                let target = credential_store_resource("vault", mount.as_ref());
                if args.operands.len() == 3
                    && stated_credential_args(
                        builder,
                        node,
                        ctx.argv,
                        &["-address", "-namespace"],
                        &[],
                    )
                    && !matches!(target, ResourceExpr::Unresolved { .. })
                {
                    request_exact = true;
                }
                emit_credential_effects(
                    builder,
                    ctx,
                    node,
                    CREDENTIAL_DELETE,
                    vec![target],
                    attrs,
                    request_exact,
                );
                return;
            }
            _ => {
                // Status, mounts, key listings and KV metadata carry no
                // secret value.
                let words = match (args.verb(0), args.verb(1), args.verb(2)) {
                    (Some("status"), _, _) => Some(1..=1),
                    (Some("secrets"), Some("list"), _) => Some(2..=2),
                    (Some("list"), _, _) => Some(2..=2),
                    (Some("kv"), Some("list"), _) => Some(2..=3),
                    (Some("kv"), Some("metadata"), Some("get")) => Some(4..=4),
                    _ => None,
                };
                if !emit_credential_metadata_read(
                    builder,
                    ctx,
                    node,
                    words,
                    &["-mount", "-format", "-address", "-namespace"],
                    &["-detailed"],
                    true,
                ) {
                    credential_unmodeled_subcommand(builder, node);
                }
                return;
            }
        };
        if matches!(args.verb(0), Some("kv")) {
            match args.verb(1) {
                Some("get") => {
                    attrs.insert("mode".into(), AttrValue::String("value".into()));
                    attrs.insert("workflow".into(), AttrValue::String("ordinary".into()));
                    attrs.insert("purpose".into(), AttrValue::String("explicit".into()));
                }
                Some("delete" | "destroy" | "metadata") => {}
                _ => {}
            }
        }
        let target = if let Some(mount) = args.flag("-mount") {
            named_credential_resource("vault", Some(mount), args.operands.get(position))
        } else if let Some(path) = args.operands.get(position).and_then(Word::as_literal) {
            let (mount, path) = path
                .split_once('/')
                .map_or((path, None), |(m, p)| (m, Some(Word::literal(p))));
            credential_resource("vault", Some(&Word::literal(mount)), path.as_ref())
        } else {
            unresolved_resource("credential")
        };
        let value_flags: &[&str] = match (args.verb(0), args.verb(1), args.verb(2)) {
            (Some("kv"), Some("get"), _) => &[
                "-mount",
                "-version",
                "-format",
                "-field",
                "-address",
                "-namespace",
            ],
            (Some("kv"), Some("delete"), _) => &[
                "-mount",
                "-versions",
                "-format",
                "-field",
                "-address",
                "-namespace",
            ],
            (Some("kv"), Some("destroy"), _) => {
                &["-mount", "-versions", "-format", "-address", "-namespace"]
            }
            (Some("kv"), Some("metadata"), Some("delete")) => &["-mount", "-address", "-namespace"],
            // The generic `read` takes a full path, so it has no `-mount`.
            (Some("read"), _, _) => &["-format", "-field", "-address", "-namespace"],
            _ => &[],
        };
        // Vault parses flags after the leaf command and stops at the first
        // operand. The general credential parser accepts interspersed flags.
        let argv = if value_flags.is_empty() {
            std::borrow::Cow::Borrowed(ctx.argv)
        } else {
            credential_request_args(builder, node, ctx.argv, value_flags, &[])
        };
        let prefix_ok = (0..position)
            .all(|index| argv.get(index + 1).and_then(Word::as_literal) == args.verb(index));
        let mut index = position + 1;
        while index < argv.len().saturating_sub(1) {
            let Some(text) = argv[index].as_literal() else {
                break;
            };
            let key = text.split_once('=').map_or(text, |(key, _)| key);
            if !value_flags.contains(&key) {
                break;
            }
            index += if text.contains('=') { 1 } else { 2 };
        }
        // `-versions` is a string slice flag: every occurrence adds versions.
        let mut versions = Vec::new();
        let mut words = ctx.argv.iter().skip(1);
        while let Some(word) = words.next() {
            match word.as_literal() {
                Some("-versions") => versions.push(words.next().and_then(Word::as_literal)),
                Some(text) => versions.extend(text.strip_prefix("-versions=").map(Some)),
                None => {}
            }
        }
        if versions.len() > 1
            && let Some(joined) = versions
                .iter()
                .copied()
                .collect::<Option<Vec<_>>>()
                .map(|versions| versions.join(","))
        {
            attrs.insert("version".into(), AttrValue::String(joined));
        }
        let versions_ok = versions.iter().all(|word| {
            word.is_some_and(|text| {
                text.split(',').all(|version| {
                    version
                        .trim()
                        .parse::<u64>()
                        .is_ok_and(|version| version > 0)
                })
            })
        }) && (args.verb(1) != Some("destroy") || !versions.is_empty());
        let version_ok = args.flag("-version").is_none_or(|word| {
            word.as_literal().is_some_and(|text| {
                text.parse::<u64>()
                    .is_ok_and(|version| version <= i64::MAX as u64)
            })
        });
        let format_ok = args.flag("-format").is_none_or(|word| {
            matches!(
                word.as_literal(),
                Some("table" | "json" | "yaml" | "pretty")
            )
        });
        if !value_flags.is_empty()
            && prefix_ok
            && index + 1 == argv.len()
            && strict_repeated_credential_args(&argv, value_flags, &[], &["-versions"])
            && ["-mount", "-version", "-versions", "-format", "-field"]
                .iter()
                .all(|flag| value_flags.contains(flag) || args.flag(flag).is_none())
            && versions_ok
            && version_ok
            && format_ok
            && !matches!(target, ResourceExpr::Unresolved { .. })
            && args.operands.len() == position + 1
        {
            request_exact = true;
        }
        emit_credential_effects(
            builder,
            ctx,
            node,
            operation,
            vec![target],
            attrs,
            request_exact,
        );
    }
}

fn vault_request_preview(argv: &[Word], leaf: usize) -> bool {
    let values = [
        "-mount",
        "-version",
        "-versions",
        "-format",
        "-field",
        "-address",
        "-namespace",
    ];
    let mut preview = [false; 2];
    let mut words = argv.iter().skip(leaf + 1);
    while let Some(word) = words.next().and_then(Word::as_literal) {
        if word == "--" || !word.starts_with('-') {
            break;
        }
        let (flag, attached) = word
            .split_once('=')
            .map_or((word, None), |(flag, value)| (flag, Some(value)));
        if let Some(mode) = ["-output-curl-string", "-output-policy"]
            .iter()
            .position(|name| *name == flag)
        {
            let enabled =
                attached.map_or(Some(true), super::credential_cli_args::parse_go_cli_bool);
            if let Some(enabled) = enabled {
                preview[mode] = enabled;
            }
        } else if values.contains(&flag) && attached.is_none() {
            words.next();
        }
    }
    preview.into_iter().any(|enabled| enabled)
}

/// The path a generic `vault delete` or `vault write` sends its request to.
/// Vault parses its options before the path and stops at the first operand;
/// a delete takes nothing after the path, and a write's later words are its
/// data, which never change the path. A write without data is refused before
/// any request ("Must supply data or use -force").
fn vault_request_path(argv: &[Word]) -> Option<&str> {
    let mut index = 2;
    loop {
        let text = argv.get(index)?.as_literal()?;
        if !text.starts_with('-') {
            break;
        }
        let (key, value) = match text.split_once('=') {
            Some((key, value)) => (key, value),
            None => {
                index += 1;
                (text, argv.get(index)?.as_literal()?)
            }
        };
        if !matches!(key, "-address" | "-namespace") || value.is_empty() {
            return None;
        }
        index += 1;
    }
    let delete = argv[1].as_literal() == Some("delete");
    (delete == (index + 1 == argv.len()))
        .then(|| argv[index].as_literal())
        .flatten()
}
