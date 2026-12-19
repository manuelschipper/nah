use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, Domain, ObservationOutcome, PathKind,
    ProvenanceRef, ResourceExpr,
};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::args::strip_literal_prefix;
use crate::models::common::{
    arg_effect, arg_node, content_read_effect, operand_effect, program_input_attrs,
    program_output_attrs,
};
use crate::word::{Word, WordPart};

use super::options::{Class, CurlArgs, CurlFlag, Handling, OptionSpec};
use super::{
    at_file_read, create_output_dirs, curl_config_boundary, curl_file_is_stdin,
    http_transfer_endpoint_expr, names_stdout,
};

pub(super) fn option_boundary(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: u32,
    option: &OptionSpec,
    reason: &str,
) {
    let argument = arg_node(builder, ctx, index);
    builder.boundary(Boundary {
        reason: BoundaryReason::MODEL_COVERAGE,
        class: BoundaryClass::Unmodeled,
        scope: BoundaryScope::Invocation,
        affected_resource: None,
        callee: None,
        domains: option
            .class
            .domains()
            .iter()
            .map(|name| Domain::new(*name))
            .collect(),
        provenance: vec![argument, model_node],
        limit: None,
        detail: Some(format!("curl {}: {reason}", option.name)),
    });
}

/// The default search is separate from argv parsing. Report files the host
/// shows present without speculating about the contents of an ambient config.
pub(super) fn default_config_read(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    disabled: bool,
) {
    if disabled {
        return;
    }
    let xdg_home = ctx.environment_value("XDG_CONFIG_HOME");
    let use_default_xdg =
        !matches!(&xdg_home, Some(ResourceExpr::Literal { value }) if !value.is_empty());
    for (variable, file) in [
        ("CURL_HOME", ".curlrc"),
        ("XDG_CONFIG_HOME", "curlrc"),
        ("HOME", ".curlrc"),
        ("CURL_HOME", ".config/curlrc"),
        ("HOME", ".config/curlrc"),
    ] {
        if file.starts_with(".config/") && !use_default_xdg {
            break;
        }
        let Some(ResourceExpr::Literal { value }) = ctx.environment_value(variable) else {
            continue;
        };
        if !value.starts_with('/') {
            continue;
        }
        let path = crate::paths::join_cwd(&value, file);
        if matches!(builder.budget().observe_path(&path),
            ObservationOutcome::Path(fact) if matches!(fact.kind, PathKind::File | PathKind::Symlink))
        {
            let word = Word::literal(path);
            operand_effect(
                builder,
                ctx,
                model_node,
                0,
                &word,
                "filesystem.read",
                program_input_attrs(),
            );
            curl_config_boundary(builder, model_node, 0, &word);
            break;
        }
    }
}

/// A byte source introduced with @ is opened during argument parsing. A dash
/// or a descriptor path denotes stdin for these options, which no file read
/// states.
pub(super) fn at_input(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: u32,
    value: &Word,
    offset: usize,
) {
    let file = strip_literal_prefix(value, offset);
    if file
        .as_literal()
        .is_none_or(|file| !file.is_empty() && !curl_file_is_stdin(file))
    {
        content_read_effect(
            builder,
            ctx,
            model_node,
            index,
            &file,
            program_input_attrs(),
        );
    }
}

/// How a value of a curl option names a file it reads with `@FILE`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum AtInputGrammar {
    /// `-d @body`: the whole value after a leading `@`.
    Data,
    /// `--data-urlencode name@file`: after the first `@`, unless `name=`
    /// or a `--url-query` `+` spells content instead.
    UrlEncoded,
    /// `-H @headers`: a leading `@`, else the value is inline.
    WholeValue,
    /// `--ech ecl:@list`.
    Ech,
    /// `--variable name@file`, unless `name=` comes first.
    Variable,
}

/// The `@FILE` grammar of `option`, the one table of curl options whose
/// values may read a file this way. `--form` has its own, in `form_input`.
pub(super) fn at_input_grammar(option: &str) -> Option<AtInputGrammar> {
    Some(match option {
        "--data" | "--data-ascii" | "--data-binary" | "--json" => AtInputGrammar::Data,
        "--data-urlencode" | "--url-query" => AtInputGrammar::UrlEncoded,
        "--header" | "--proxy-header" | "--url" | "--write-out" => AtInputGrammar::WholeValue,
        "--ech" => AtInputGrammar::Ech,
        "--variable" => AtInputGrammar::Variable,
        _ => return None,
    })
}

/// Where the file name starts in a value of `option` that reads a file
/// through its `@FILE` grammar ([`at_input_grammar`]), read from the
/// value's literal start. The `--url` grammar also serves a URL operand.
pub(super) fn at_input_offset(option: &str, prefix: &str) -> Option<usize> {
    let marker = match at_input_grammar(option)? {
        AtInputGrammar::Data | AtInputGrammar::WholeValue => 0,
        AtInputGrammar::UrlEncoded => {
            // The name=content form takes precedence over name@file.
            if option == "--url-query" && prefix.starts_with('+') || prefix.contains('=') {
                return None;
            }
            prefix.find('@')?
        }
        AtInputGrammar::Ech => {
            const FILE_PREFIX: &str = "ecl:@";
            return prefix
                .get(..FILE_PREFIX.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(FILE_PREFIX))
                .then_some(FILE_PREFIX.len());
        }
        AtInputGrammar::Variable => prefix.find(['@', '='])?,
    };
    (prefix.as_bytes().get(marker) == Some(&b'@')).then_some(marker + 1)
}

/// A finite choice of inline values cannot turn into a file operand.
fn may_select_at_input(value: &Word) -> bool {
    if let [WordPart::Union(alternatives)] = value.parts.as_slice() {
        return alternatives.iter().any(may_select_at_input);
    }
    let prefix = value.literal_prefix();
    prefix.starts_with('@') || (prefix.is_empty() && value.as_literal().is_none())
}

pub(super) fn parse_time_option(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    flag: &CurlFlag,
    transfer: bool,
) {
    let (Some(index), Some(value)) = (flag.value_index, flag.value.as_ref()) else {
        return;
    };
    let prefix = value.literal_prefix();
    match flag.option.name {
        "--form" => super::form_input::emit_form_reads(builder, ctx, model_node, flag, transfer),
        name if matches!(
            at_input_grammar(name),
            Some(AtInputGrammar::Data | AtInputGrammar::UrlEncoded)
        ) =>
        {
            at_file_read(builder, ctx, model_node, index, value, flag.option);
        }
        name if at_input_grammar(name) == Some(AtInputGrammar::WholeValue) => {
            if let Some(offset) = at_input_offset(flag.option.name, prefix) {
                at_input(builder, ctx, model_node, index, value, offset);
            } else if may_select_at_input(value) {
                option_boundary(
                    builder,
                    ctx,
                    model_node,
                    index,
                    flag.option,
                    "the value may select file input",
                );
            }
        }
        "--ech" => {
            const FILE_PREFIX: &str = "ecl:@";
            if let Some(offset) = at_input_offset(flag.option.name, prefix) {
                at_input(builder, ctx, model_node, index, value, offset);
            } else if value.as_literal().is_none()
                && FILE_PREFIX
                    .get(..prefix.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
            {
                option_boundary(
                    builder,
                    ctx,
                    model_node,
                    index,
                    flag.option,
                    "the ECH value may select file input",
                );
            }
        }
        "--variable" => {
            if prefix.contains(['@', '=']) {
                if let Some(offset) = at_input_offset(flag.option.name, prefix) {
                    at_input(builder, ctx, model_node, index, value, offset);
                }
            } else if value.as_literal().is_none() {
                option_boundary(
                    builder,
                    ctx,
                    model_node,
                    index,
                    flag.option,
                    "the variable value may select file input",
                );
            }
        }
        "--stderr" if !names_stdout(value.as_literal()) && value.as_literal() != Some("") => {
            operand_effect(
                builder,
                ctx,
                model_node,
                index,
                value,
                "filesystem.write",
                Default::default(),
            );
        }
        _ => {}
    }
}

pub(super) fn option_effect(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    scanned: CurlArgs<'_>,
    flag: &CurlFlag,
) {
    let index = scanned.value_argument(flag);
    let option = flag.option;
    let gap = |builder: &mut PlanBuilder, reason| {
        option_boundary(builder, ctx, model_node, index, option, reason)
    };
    match option.handling {
        Handling::Gap => gap(builder, option.class.gap()),
        Handling::File | Handling::Cache => {
            if scanned
                .last(option.name)
                .is_some_and(|last| !std::ptr::eq(last, flag))
            {
                return;
            }
            let Some(value) = flag
                .value
                .as_ref()
                .filter(|value| value.as_literal() != Some(""))
            else {
                return;
            };
            if matches!(option.name, "--capath" | "--proxy-capath")
                && value.as_literal().is_none_or(|text| text.contains(':'))
            {
                gap(
                    builder,
                    "the CA directory list depends on the TLS backend and platform",
                );
                return;
            }
            if option.class == Class::Read {
                operand_effect(
                    builder,
                    ctx,
                    model_node,
                    index,
                    value,
                    "filesystem.read",
                    if flag.option.name == "--cacert" {
                        Default::default()
                    } else {
                        program_input_attrs()
                    },
                );
            }
            if (option.class == Class::Write || option.handling == Handling::Cache)
                && !(flag.option.name == "--dump-header"
                    && matches!(
                        value.as_literal(),
                        Some("-" | "%" | "/dev/stdout" | "/dev/stderr")
                    ))
                && !(option.name == "--etag-save" && names_stdout(value.as_literal()))
            {
                if matches!(option.name, "--dump-header" | "--etag-save") {
                    create_output_dirs(builder, ctx, model_node, scanned, value);
                }
                operand_effect(
                    builder,
                    ctx,
                    model_node,
                    index,
                    value,
                    "filesystem.write",
                    Default::default(),
                );
            }
        }
        Handling::Peer => {
            // The proxy options share a single first-hop selector. A proxy
            // may still be bypassed by a no-proxy match, so this is a May.
            const PROXIES: &[&str] = &[
                "--proxy",
                "--proxy1.0",
                "--socks4",
                "--socks4a",
                "--socks5",
                "--socks5-hostname",
            ];
            if PROXIES.contains(&flag.option.name)
                && (scanned
                    .flags
                    .iter()
                    .rfind(|f| PROXIES.contains(&f.option.name))
                    .is_some_and(|f| !std::ptr::eq(flag, f))
                    || scanned.value_of(&["--noproxy"]).and_then(Word::as_literal) == Some("*"))
            {
                return;
            }
            if let Some(value) = flag
                .value
                .as_ref()
                .filter(|value| value.as_literal() != Some(""))
            {
                arg_effect(
                    builder,
                    ctx,
                    model_node,
                    index,
                    "network.connect",
                    http_transfer_endpoint_expr(value),
                    Default::default(),
                );
                gap(
                    builder,
                    "the option changes routing and which peers can see request data",
                );
            }
        }
        Handling::Handled => {
            parse_time_option(builder, ctx, model_node, flag, true);
            let Some(value) = flag.value.as_ref() else {
                return;
            };
            match flag.option.name {
                "--cert" | "--proxy-cert" | "--key" | "--proxy-key" => {
                    if scanned
                        .last(option.name)
                        .is_some_and(|last| !std::ptr::eq(last, flag))
                    {
                        return;
                    }
                    let cert = matches!(flag.option.name, "--cert" | "--proxy-cert");
                    let kind = match flag.option.name {
                        "--cert" => "--cert-type",
                        "--proxy-cert" => "--proxy-cert-type",
                        "--key" => "--key-type",
                        _ => "--proxy-key-type",
                    };
                    if value.literal_prefix().starts_with("pkcs11:")
                        || scanned
                            .value_of(&[kind])
                            .and_then(Word::as_literal)
                            .is_some_and(|typ| {
                                typ.eq_ignore_ascii_case("ENG") || typ.eq_ignore_ascii_case("PROV")
                            })
                    {
                        gap(
                            builder,
                            "the TLS backend selects the credential outside the filesystem",
                        );
                    } else {
                        let file = value.as_literal().filter(|_| cert).map(cert_filename);
                        operand_effect(
                            builder,
                            ctx,
                            model_node,
                            index,
                            file.as_ref().unwrap_or(value),
                            "filesystem.read",
                            if flag.option.name.starts_with("--proxy-") {
                                program_input_attrs()
                            } else {
                                Default::default()
                            },
                        );
                    }
                }
                "--pinnedpubkey" | "--proxy-pinnedpubkey" => {
                    if scanned
                        .last(option.name)
                        .is_some_and(|last| !std::ptr::eq(last, flag))
                    {
                        return;
                    }
                    if let Some(path) = value.as_literal() {
                        if !path.is_empty() && !path.starts_with("sha256//") {
                            operand_effect(
                                builder,
                                ctx,
                                model_node,
                                index,
                                value,
                                "filesystem.read",
                                program_input_attrs(),
                            );
                        }
                    } else {
                        gap(
                            builder,
                            "the public key may be a local file or a set of hashes",
                        );
                    }
                }
                "--request" if value.as_literal().is_none() => {
                    gap(
                        builder,
                        "the request method comes from the argument at runtime",
                    );
                }
                "--engine" => gap(
                    builder,
                    "the TLS backend selects the requested crypto engine",
                ),
                "--write-out" => {
                    if scanned
                        .last(option.name)
                        .is_some_and(|last| !std::ptr::eq(last, flag))
                    {
                        return;
                    }
                    if value.literal_prefix().starts_with('@') || value.as_literal().is_none() {
                        gap(builder, "the format may select a local file with %output");
                    } else if let Some(format) = value.as_literal() {
                        write_out_files(builder, ctx, model_node, index, format);
                    }
                }
                "--url" if value.literal_prefix().starts_with('@') => {
                    gap(
                        builder,
                        "the URL list supplies the destinations and output filenames",
                    );
                }
                _ => {}
            }
        }
        Handling::Silent => {}
    }
}

/// Curl splits a client certificate and password at the first unescaped
/// colon following the filename. Backslash escapes colon and backslash.
fn cert_filename(value: &str) -> Word {
    let mut path = String::new();
    let mut chars = value.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            ':' if path.len() != 1 || !matches!(chars.peek(), Some('/' | '\\')) => break,
            '\\' if matches!(chars.peek(), Some(':' | '\\')) => path.push(chars.next().unwrap()),
            _ => path.push(ch),
        }
    }
    Word::literal(path)
}

fn write_out_files(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: u32,
    mut format: &str,
) {
    while let Some(marker) = format.find(['\\', '%']) {
        let (kind, tail) = format[marker..].split_at(1);
        format = tail;
        if kind == "%" {
            if let Some((file, rest)) = tail.strip_prefix("output{").and_then(|s| s.split_once('}'))
            {
                format = rest;
                let path = file.strip_prefix(">>").unwrap_or(file);
                // curl's destination buffer is 512 bytes including its terminator.
                if !path.is_empty() && path.len() < 512 {
                    let mut attributes = program_output_attrs();
                    if path != file {
                        attributes.insert("append".into(), effinterp_proto::AttrValue::Bool(true));
                    }
                    operand_effect(
                        builder,
                        ctx,
                        model_node,
                        index,
                        &Word::literal(path),
                        "filesystem.write",
                        attributes,
                    );
                }
                continue;
            }
            if let Some((_, rest)) = ["{", "header{", "time{"].iter().find_map(|prefix| {
                tail.strip_prefix(prefix)
                    .and_then(|body| body.split_once('}'))
            }) {
                format = rest;
                continue;
            }
        }
        if let Some(ch) = format.chars().next() {
            format = &format[ch.len_utf8()..];
        }
    }
}
