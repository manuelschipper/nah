use std::borrow::Cow;

use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, BoundaryScope, Domain, Effect, Modality,
    Operation, ProvenanceRef, ResourceExpr, ResourceIdentity,
};

use crate::builder::PlanBuilder;
use crate::models::common::{
    Attrs, arg_effect, arg_node, fs_arg_effect, fs_full_no_spawn, operand_effect,
    program_input_attrs, program_output_attrs, unnamed_download_attrs,
    unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx};
use crate::process_paths::names_stdin_descriptor;
use crate::value::unresolved_resource;
use crate::word::{Word, WordPart};

use super::http_transfer::{
    SentArguments, authentication_header_kind, certifiable_https_url,
    declare_full_network_coverage, host_environment_header, http_transfer_endpoint_expr,
    names_stdout, plain_literal_header, record_http_transfer, url_basename,
};
use super::network_endpoint::parse_network_endpoint_operand;

mod filename_globs;
mod form_input;
mod option_effects;
mod options;

use option_effects::{default_config_read, option_boundary, option_effect, parse_time_option};
use options::{Class, CurlArgs, CurlFlag, OptionSpec};

/// Curl selects each output for one URL, in command-line order.
pub(super) struct Curl;

/// What a `file://` operand names. curl's FILE protocol opens the path
/// itself — no socket, no server — and accepts only an empty or `localhost`
/// authority for it. Any other authority names neither a file curl reads nor
/// an endpoint it reaches.
enum FileUrl {
    Local(String),
    Foreign,
}

fn file_url(word: &Word) -> Option<FileUrl> {
    let text = word.as_literal()?;
    let rest = text
        .get(..7)
        .filter(|prefix| prefix.eq_ignore_ascii_case("file://"))
        .map(|_| &text[7..])?;
    let (authority, path) = match rest.find('/') {
        Some(index) => rest.split_at(index),
        None => (rest, ""),
    };
    if !authority.is_empty() && !authority.eq_ignore_ascii_case("localhost") {
        return Some(FileUrl::Foreign);
    }
    Some(FileUrl::Local(path.to_string()))
}

/// The local side of a `file://` transfer: curl reads the named path for a
/// download and writes it for an upload, both as ordinary file access.
fn local_file_effect(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: u32,
    path: &str,
    uploading: bool,
) -> Option<u32> {
    let word = Word::literal(path);
    // A percent-encoded or query-bearing spelling names a different file than
    // its literal bytes do, so it stays unresolved within its family.
    let resource = if path.starts_with('/') && !path.contains(['%', '?', '#']) {
        ctx.resolve_fs_word(&word)
    } else {
        unresolved_resource("filesystem")
    };
    let (operation, attributes) = if uploading {
        ("filesystem.write", program_output_attrs())
    } else {
        ("filesystem.read", program_input_attrs())
    };
    fs_arg_effect(
        builder, ctx, model_node, index, &word, operation, resource, attributes,
    )
}

/// The file marker in data and URL-encoded operands.
fn at_file_read(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: u32,
    value: &Word,
    option: &OptionSpec,
) {
    let urlencode = option_effects::at_input_grammar(option.name)
        == Some(option_effects::AtInputGrammar::UrlEncoded);
    let head = value.literal_prefix();
    // The name=content form takes precedence over name@file for URL encoding.
    if option.name == "--url-query" && head.starts_with('+') || urlencode && head.contains('=') {
        return;
    }
    let selects_later = if urlencode {
        !head.contains('@')
    } else {
        head.is_empty()
    };
    if let Some(offset) = option_effects::at_input_offset(option.name, head) {
        option_effects::at_input(builder, ctx, model_node, index, value, offset);
    } else if value.as_literal().is_none() && selects_later {
        option_boundary(
            builder,
            ctx,
            model_node,
            index,
            option,
            "the value may select local file input",
        );
    }
}

const CURL_UPLOAD_FLAGS: &[&str] = &[
    "--data",
    "--data-binary",
    "--data-raw",
    "--data-urlencode",
    "--data-ascii",
    "--json",
    "--url-query",
    "--form",
    "--form-string",
];

const CURL_HEADER_FLAGS: &[&str] = &[
    "--header",
    "--user",
    "--cookie",
    "--user-agent",
    "--referer",
];

fn transfer_urls(scanned: CurlArgs<'_>) -> Vec<(u32, &Word)> {
    let mut urls = scanned
        .operands
        .iter()
        .copied()
        .chain(scanned.values_of(&["--url"]))
        .filter(|(_, word)| !word.literal_prefix().starts_with('@'))
        .collect::<Vec<_>>();
    urls.sort_by_key(|(index, _)| *index);
    urls
}

fn output_flags(scanned: CurlArgs<'_>) -> Vec<&CurlFlag> {
    let mut remote_name_all = false;
    scanned
        .flags
        .iter()
        .filter(|flag| match flag.option.name {
            "--remote-name-all" => {
                remote_name_all = flag.enabled;
                false
            }
            "--remote-name" => flag.enabled || remote_name_all,
            "--output" | "--out-null" => true,
            _ => false,
        })
        .collect()
}

fn upload_flags(scanned: CurlArgs<'_>) -> impl Iterator<Item = &CurlFlag> {
    scanned
        .flags
        .iter()
        .filter(|flag| flag.option.name == "--upload-file")
}

/// `-T -` and `-T .` upload curl's standard input, as does a path that
/// opens it.
fn upload_uses_stdin(value: &Word) -> bool {
    value
        .as_literal()
        .is_some_and(|file| file == "." || curl_file_is_stdin(file))
}

/// A file name curl reads its standard input through: the `-` its manual
/// gives for stdin, or a path of descriptor 0 that every host curl runs on
/// has (`/dev/stdin`, `/dev/fd/0`), which curl opens like any file. The
/// `/proc` spellings are left to the builder's process-path reading, since
/// `curl_flow_info` sees only words, not the host.
pub(super) fn curl_file_is_stdin(file: &str) -> bool {
    file == "-" || names_stdin_descriptor(file, false)
}

/// The file a literal `--data-urlencode` or `--url-query` value names after
/// its `@` marker. A `=` anywhere makes the rest inline content, and
/// `--url-query` sends a value that starts with `+` as it is.
fn urlencoded_file<'a>(option: &OptionSpec, value: &'a str) -> Option<&'a str> {
    if option.name == "--url-query" && value.starts_with('+') || value.contains('=') {
        return None;
    }
    value.split_once('@').map(|(_, file)| file)
}

/// Whether this option sends the bytes of curl's standard input with the
/// request, by the file marker curl's manual gives each option: `@-` for
/// `--data`, `--data-ascii`, `--data-binary`, `--json` and `--header`;
/// `@-` or `name@-` for `--data-urlencode` and `--url-query`; an `@-` or
/// `<-` part of `--form`. `--data-raw` and `--form-string` read no file.
fn option_sends_stdin(flag: &CurlFlag) -> bool {
    let Some(value) = flag.value.as_ref().and_then(Word::as_literal) else {
        return false;
    };
    match flag.option.name {
        "--data" | "--data-binary" | "--data-ascii" | "--json" | "--header" => {
            value.strip_prefix('@').is_some_and(curl_file_is_stdin)
        }
        "--data-urlencode" | "--url-query" => {
            urlencoded_file(flag.option, value).is_some_and(curl_file_is_stdin)
        }
        "--form" => form_input::form_uses_stdin(value),
        _ => false,
    }
}

/// Whether this option reads curl's standard input, as request bytes
/// (`option_sends_stdin`) or as other program input, by the file name its
/// value gives in curl's manual: `-T -` or `-T .`; `-K -`; `-b -`; `@-`
/// for `--proxy-header`, `--write-out` and `--url`; `name@-` for
/// `--variable`; `ecl:@-` for `--ech`; and a `--form` part's headers file
/// (`;headers=@/dev/stdin`), which curl only opens, so `-` there is a file.
/// Options curl reads only for a transfer count when `transfer` is set; the
/// others curl reads while parsing argv, before a display option ends it.
fn option_reads_stdin(flag: &CurlFlag, transfer: bool) -> bool {
    let Some(value) = flag.value.as_ref().and_then(Word::as_literal) else {
        return false;
    };
    let at_stdin = |offset: usize| {
        value
            .get(offset..)
            .and_then(|rest| rest.strip_prefix('@'))
            .is_some_and(curl_file_is_stdin)
    };
    match flag.option.name {
        "--upload-file" | "--cookie" if !transfer => false,
        "--upload-file" => flag.value.as_ref().is_some_and(upload_uses_stdin),
        "--cookie" | "--config" => curl_file_is_stdin(value),
        "--proxy-header" | "--write-out" | "--url" => at_stdin(0),
        "--variable" => value
            .find(['@', '='])
            .is_some_and(|marker| value.as_bytes()[marker] == b'@' && at_stdin(marker)),
        "--ech" => {
            value
                .get(..4)
                .is_some_and(|head| head.eq_ignore_ascii_case("ecl:"))
                && at_stdin(4)
        }
        "--form" => {
            form_input::form_headers_use_stdin(value)
                || transfer && form_input::form_uses_stdin(value)
        }
        _ => option_sends_stdin(flag),
    }
}

/// Whether curl reads its standard input as program input in this
/// invocation: an option above, or a URL-list operand (`curl @-`).
fn curl_reads_stdin(scanned: CurlArgs<'_>, transfer: bool) -> bool {
    scanned
        .flags
        .iter()
        .any(|flag| option_reads_stdin(flag, transfer))
        || scanned.operands.iter().any(|(_, word)| {
            word.as_literal()
                .and_then(|value| value.strip_prefix('@'))
                .is_some_and(curl_file_is_stdin)
        })
}

/// Whether the last `--write-out` reads its format from standard input
/// (`-w @-`): curl prints that text, its variables replaced, after the
/// transfer.
fn write_out_reads_stdin(scanned: CurlArgs<'_>) -> bool {
    scanned
        .last("--write-out")
        .and_then(|flag| flag.value.as_ref()?.as_literal())
        .and_then(|value| value.strip_prefix('@'))
        .is_some_and(curl_file_is_stdin)
}

fn remote_output(scanned: CurlArgs<'_>, output: Option<&CurlFlag>, url_index: u32) -> bool {
    if let Some(flag) = output {
        return flag.option.name == "--remote-name" && flag.enabled;
    }
    scanned
        .flags
        .iter()
        .rfind(|flag| flag.option.name == "--remote-name-all" && flag.index < url_index)
        .is_some_and(|flag| flag.enabled)
}

/// Curl prepends the output directory to the selected filename.
fn output_path<'a>(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    scanned: CurlArgs<'_>,
    file: &'a Word,
) -> Cow<'a, Word> {
    let Some(flag) = scanned.last("--output-dir") else {
        return Cow::Borrowed(file);
    };
    let Some(directory) = flag.value.as_ref().filter(|w| w.as_literal() != Some("")) else {
        return Cow::Borrowed(file);
    };
    // A known leaf and an opaque directory establish no path component
    // before the leaf. Keep the write unresolved instead of spelling the
    // leaf as a slash-rooted fragment of a shell-computed pathname.
    if file
        .as_literal()
        .is_some_and(|name| !name.contains(['/', '\\']) && !matches!(name, "" | "." | ".."))
        && matches!(
            ctx.resolve_fs_content_word(directory),
            ResourceExpr::Unresolved { .. }
        )
    {
        option_boundary(
            builder,
            ctx,
            model_node,
            scanned.value_argument(flag),
            flag.option,
            "the output directory is computed at runtime",
        );
        return Cow::Owned(Word::new(vec![WordPart::Unknown]));
    }
    let mut parts = directory.parts.clone();
    parts.push(WordPart::Literal("/".into()));
    parts.extend(file.parts.iter().cloned());
    Cow::Owned(Word::new(parts))
}

fn create_output_dirs(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    scanned: CurlArgs<'_>,
    file: &Word,
) {
    let Some(flag) = scanned.last("--create-dirs").filter(|flag| flag.enabled) else {
        return;
    };
    if let Some(path) = file.as_literal() {
        let platform = crate::paths::path_platform(ctx.cwd);
        let parent = if platform == effinterp_proto::PathPlatform::Windows {
            path.rsplit_once(['/', '\\'])
        } else {
            path.rsplit_once('/')
        };
        if let Some((parent, _)) = parent.filter(|(parent, _)| !parent.is_empty()) {
            operand_effect(
                builder,
                ctx,
                model_node,
                flag.index,
                &Word::literal(parent),
                "filesystem.create",
                Attrs::from([("parents".into(), AttrValue::Bool(true))]),
            );
        }
    } else {
        option_boundary(
            builder,
            ctx,
            model_node,
            flag.index,
            flag.option,
            "the output directory hierarchy depends on the filename",
        );
    }
}

fn curl_download_destination(
    builder: &mut PlanBuilder,
    base: ResourceExpr,
    remote_header_name: bool,
    no_clobber: bool,
) -> ResourceExpr {
    let selected = if remote_header_name {
        ResourceExpr::Property {
            base: Box::new(base),
            name: "curl_content_disposition_or_remote_name".into(),
        }
    } else {
        base
    };
    let destination_is_absent = no_clobber
        && matches!(
            &selected,
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path }
            } if path.starts_with('/')
                && matches!(
                    builder.budget().observe_path(path),
                    effinterp_proto::ObservationOutcome::Path(fact)
                        if fact.kind == effinterp_proto::PathKind::Missing
                )
        );
    if no_clobber && !destination_is_absent {
        ResourceExpr::Property {
            base: Box::new(selected),
            name: "curl_no_clobber_available_filename".into(),
        }
    } else {
        selected
    }
}

fn curl_download_attributes(remote_header_name: bool, no_clobber: bool) -> Attrs {
    let mut attributes = program_output_attrs();
    if remote_header_name {
        attributes.insert("remote_header_name".into(), AttrValue::Bool(true));
    }
    if no_clobber {
        attributes.insert("no_clobber".into(), AttrValue::Bool(true));
    }
    attributes
}

/// A curl filename template can substitute URL glob captures into its leaf.
fn curl_filename_template(path: &str) -> bool {
    path.as_bytes()
        .windows(2)
        .any(|pair| pair[0] == b'#' && (pair[1].is_ascii_digit() || pair[1] == b'<'))
}

fn curl_output_parent(path: &Word) -> Option<Word> {
    let path = path.as_literal()?;
    let (parent, _) = path.rsplit_once('/').unwrap_or((".", path));
    (!curl_filename_template(parent))
        .then(|| Word::literal(if parent.is_empty() { "/" } else { parent }))
}

/// The operands and output selectors that can carry bytes through curl.
pub(crate) struct CurlFlowInfo {
    pub(crate) assurance: effinterp_proto::CausalAssurance,
    pub(crate) stdin_upload: bool,
    /// `-w @-` prints the format curl read from its standard input, with
    /// the assurance of that route.
    pub(crate) stdin_printed: Option<effinterp_proto::CausalAssurance>,
    pub(crate) body_read_arguments: Vec<u32>,
    pub(crate) body_value_arguments: Vec<u32>,
    pub(crate) header_arguments: Vec<u32>,
    /// Positions of `-H @file` values, under either scan's indexing: curl
    /// sends the lines it reads from that file.
    pub(crate) header_read_arguments: Vec<u32>,
    /// TLS material and cookie-file values. Producer fallback must not carry
    /// these onto the request; they configure the transfer rather than supply
    /// its body or headers.
    pub(crate) config_arguments: Vec<u32>,
    /// Output-path values (`-o`, `--output`, `--output-dir`). They name a
    /// local destination, not bytes the request sends, so the fallback must
    /// not bind them onto the request's network effect.
    pub(crate) output_value_arguments: Vec<u32>,
    /// Argument positions of URL operands curl serves from the local
    /// filesystem. Their reads carry the bytes a network response otherwise
    /// would.
    pub(crate) local_file_arguments: Vec<u32>,
    /// The words whose own text the request sends
    /// (`request_sent_arguments`).
    pub(crate) sent_arguments: SentArguments,
    pub(crate) transfers: Vec<CurlFlowTransfer>,
    pub(crate) trace: Option<CurlTrace>,
}

pub(crate) struct CurlFlowTransfer {
    /// A URL supplied to --url can carry the flag or its value's argv index.
    pub(crate) url_arguments: [u32; 2],
    pub(crate) output: CurlFlowOutput,
    pub(crate) upload_arguments: Option<[u32; 2]>,
    pub(crate) upload_stdin: bool,
}

/// Where one curl response is sent. An argument selector holds its argv index.
#[derive(Clone, Copy)]
pub(crate) enum CurlFlowOutput {
    Argument(u32),
    RemoteName,
    Stdout,
    Discard,
}

pub(crate) enum CurlTraceOutput {
    Stdout,
    Stderr,
    File(String),
}

pub(crate) struct CurlTrace {
    pub(crate) output: CurlTraceOutput,
    pub(crate) arguments: Vec<u32>,
    pub(crate) stdin_upload: bool,
}

/// The last trace or verbosity option chooses the debug stream. A config
/// file leaves the active trace and its destination open.
fn trace_destination(scan: CurlArgs<'_>) -> Result<Option<(u32, CurlTraceOutput)>, &CurlFlag> {
    let Some(flag) = scan
        .flags
        .iter()
        .rev()
        .find(|flag| matches!(flag.option.name, "--trace" | "--trace-ascii" | "--verbose"))
    else {
        return Ok(None);
    };
    if !matches!(flag.option.name, "--trace" | "--trace-ascii") {
        return Ok(None);
    }
    if scan.has(&["--config"]) {
        return Err(flag);
    }
    let index = flag.value_index.ok_or(flag)?;
    let path = flag.value.as_ref().and_then(Word::as_literal).ok_or(flag)?;
    let output = match path {
        "-" => CurlTraceOutput::Stdout,
        "%" => CurlTraceOutput::Stderr,
        "" => return Ok(None),
        _ => CurlTraceOutput::File(path.to_string()),
    };
    Ok(Some((index, output)))
}

fn trace_inputs(
    scan: CurlArgs<'_>,
    sent_arguments: &[u32],
    stdin_upload: bool,
) -> Option<CurlTrace> {
    let (_, output) = trace_destination(scan).ok()??;
    Some(CurlTrace {
        output,
        arguments: sent_arguments.to_vec(),
        stdin_upload,
    })
}

/// The words whose own text the request sends: a URL's path, query or
/// userinfo, and the inline values of header, body, form, query, cookie,
/// user and bearer options. A value expanded into one leaves with the
/// request. An option that names a file (`-d @file`, `-F name=<file`)
/// sends that file, not its own text; a URL's fragment, userinfo another
/// option replaces, and a bearer token another option or an
/// `Authorization` header replaces are not sent.
fn request_sent_arguments(scan: CurlArgs<'_>) -> SentArguments {
    let bearer = scan
        .flags
        .iter()
        .rfind(|flag| flag.option.name == "--oauth2-bearer")
        .and_then(|flag| flag.value_index);
    let custom_auth = scan.values_of(&["--header"]).iter().any(|(_, value)| {
        value
            .literal_prefix()
            .split([':', ';'])
            .next()
            .is_some_and(|name| name.eq_ignore_ascii_case("authorization"))
    });
    let replaces_url_auth = custom_auth || scan.has(&["--user", "--oauth2-bearer"]);
    let mut sent = SentArguments::default();
    for (index, word) in scan
        .operands
        .iter()
        .map(|(index, word)| (*index, *word))
        .chain(scan.values_of(&["--url"]))
    {
        if sent_url(word, replaces_url_auth) {
            sent.push_url(index, word);
        }
    }
    sent.whole.extend(scan.flags.iter().filter_map(|flag| {
        let value = flag.value.as_ref()?;
        let index = flag.value_index?;
        let prefix = value.literal_prefix();
        // Text the analysis does not know (a variable the call may have
        // changed) may be inline data, so it counts unless the known
        // part already selects a file.
        let unknown = value.as_literal().is_none();
        // For options that can select a file, follow the inline forms
        // whose request data comes from the argument itself.
        let inline = match flag.option.name {
            // A header is sent once its name is known. A wholly computed
            // header (`-H "$h"`) may be the request's authentication,
            // which nothing here can establish.
            "--header" => !prefix.is_empty() && !prefix.starts_with('@'),
            "--data" | "--data-binary" | "--data-ascii" | "--json" => {
                (unknown || !prefix.is_empty()) && !prefix.starts_with('@')
            }
            "--cookie" | "--form-string" => prefix.contains('=') || unknown,
            // `--url-query` reads `--data-urlencode`'s forms, after a
            // `+` that only turns its encoding off.
            "--data-urlencode" | "--url-query" => {
                let prefix = prefix.strip_prefix('+').unwrap_or(prefix);
                prefix.contains('=')
                    || value.as_literal().is_some_and(|text| !text.contains('@'))
                    || unknown && !prefix.contains('@')
            }
            // Inline content is sent whatever `;type=` or other field
            // parameters follow it.
            "--form" => match prefix.split_once('=') {
                Some((_, content)) => !content.trim_start().starts_with(['@', '<', '(']),
                None => unknown,
            },
            "--oauth2-bearer" => !custom_auth && bearer == Some(index),
            "--data-raw" | "--user" | "--user-agent" | "--referer" => true,
            _ => false,
        };
        inline.then_some(index)
    }));
    sent.normalize();
    sent
}

/// Whether curl sends a URL word's text to its server: an `http` or
/// `https` URL, or one without a scheme, which curl sends over HTTP, unless
/// another option replaces the userinfo it spells. Which of its bytes leave
/// is `SentArguments::push_url`'s.
fn sent_url(word: &Word, replaces_url_auth: bool) -> bool {
    // A URL whose end the analysis does not know is read up to that point.
    let known = word.as_literal().unwrap_or(word.literal_prefix());
    let (scheme, rest) = known.split_once("://").unwrap_or(("http", known));
    !rest.is_empty()
        && (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
        && !(replaces_url_auth
            && rest
                .split(['/', '?', '#'])
                .next()
                .is_some_and(|authority| authority.contains('@')))
}

/// Stream destinations derived from the same option-aware scan as curl's effects.
pub(crate) fn curl_flow_info(words: &[Word]) -> CurlFlowInfo {
    let invocation = options::scan(words);
    let mut scanned = invocation.all();
    if invocation.display {
        scanned.flags = &[];
        scanned.operands = &[];
    }
    let value_scanned = scanned.with_value_indices(true);
    let mut body_read_arguments = scanned
        .values_of(CURL_UPLOAD_FLAGS)
        .into_iter()
        .map(|(index, _)| index)
        .chain(
            value_scanned
                .values_of(CURL_UPLOAD_FLAGS)
                .into_iter()
                .map(|(index, _)| index),
        )
        .collect::<Vec<_>>();
    body_read_arguments.sort_unstable();
    body_read_arguments.dedup();
    let stdin_upload = scanned.flags.iter().any(option_sends_stdin);
    let transfers = if invocation.display {
        Vec::new()
    } else {
        invocation
            .transfers()
            .into_iter()
            .flat_map(|transfer| {
                let outputs = output_flags(transfer);
                let mut uploads = upload_flags(transfer);
                transfer_urls(transfer).into_iter().enumerate().map(
                    move |(position, (url_index, _))| {
                        let output = outputs.get(position).copied();
                        let output = if remote_output(transfer, output, url_index) {
                            CurlFlowOutput::RemoteName
                        } else {
                            match output {
                                Some(flag) if flag.option.name == "--out-null" => {
                                    CurlFlowOutput::Discard
                                }
                                Some(flag)
                                    if flag.option.name == "--output"
                                        && !names_stdout(
                                            flag.value.as_ref().and_then(Word::as_literal),
                                        ) =>
                                {
                                    CurlFlowOutput::Argument(flag.index)
                                }
                                _ => CurlFlowOutput::Stdout,
                            }
                        };
                        let url_value_index = transfer
                            .flags
                            .iter()
                            .find_map(|flag| {
                                (flag.option.name == "--url" && flag.index == url_index)
                                    .then_some(flag.value_index)
                                    .flatten()
                            })
                            .unwrap_or(url_index);
                        let upload = uploads
                            .next()
                            .and_then(|flag| Some((flag, flag.value.as_ref()?.nonempty()?)));
                        let upload_stdin = upload
                            .as_ref()
                            .is_some_and(|(_, value)| upload_uses_stdin(value));
                        CurlFlowTransfer {
                            url_arguments: [url_index, url_value_index],
                            output,
                            upload_arguments: upload.filter(|_| !upload_stdin).map(|(flag, _)| {
                                [flag.index, flag.value_index.unwrap_or(flag.index)]
                            }),
                            upload_stdin,
                        }
                    },
                )
            })
            .collect()
    };
    let header_arguments = value_scanned
        .flags
        .iter()
        .filter(|flag| CURL_HEADER_FLAGS.contains(&flag.option.name))
        .filter(|flag| {
            !matches!(flag.option.name, "--cookie")
                || flag
                    .value
                    .as_ref()
                    .and_then(Word::as_literal)
                    .is_none_or(|value| value.contains('='))
        })
        .filter_map(|flag| flag.value_index)
        .collect::<Vec<_>>();
    let mut header_read_arguments = [&scanned, &value_scanned]
        .into_iter()
        .flat_map(|scan| scan.values_of(&["--header"]))
        .filter(|(_, value)| value.literal_prefix().starts_with('@'))
        .map(|(index, _)| index)
        .collect::<Vec<_>>();
    header_read_arguments.sort_unstable();
    header_read_arguments.dedup();
    let mut config_arguments = scanned
        .flags
        .iter()
        .filter(|flag| {
            !CURL_UPLOAD_FLAGS.contains(&flag.option.name)
                && !CURL_HEADER_FLAGS.contains(&flag.option.name)
                && flag.option.name != "--url"
                && !matches!(
                    flag.option.name,
                    "--url-query" | "--output" | "--output-dir"
                )
                && !matches!(flag.option.class, Class::None)
        })
        .filter_map(|flag| flag.value_index)
        .collect::<Vec<_>>();
    for (index, _) in value_scanned.values_of(&["--cookie"]) {
        if !header_arguments.contains(&index) {
            config_arguments.push(index);
        }
    }
    let mut local_file_arguments = scanned
        .operands
        .iter()
        .filter(|(_, word)| matches!(file_url(word), Some(FileUrl::Local(_))))
        .map(|(index, _)| *index)
        .collect::<Vec<_>>();
    for flag in scanned
        .flags
        .iter()
        .filter(|flag| flag.option.name == "--url")
    {
        let Some(value) = flag.value.as_ref() else {
            continue;
        };
        if matches!(file_url(value), Some(FileUrl::Local(_))) {
            // Which of the two the effect carries depends on how the model
            // scanned its arguments, so both name this URL.
            local_file_arguments.push(flag.index);
            local_file_arguments.extend(flag.value_index);
        }
    }
    let sent_arguments = request_sent_arguments(value_scanned);
    // This proof covers one request with one body source and one destination.
    // Other accepted options still need an audit of their byte-routing semantics.
    let audited = invocation.issues.is_empty()
        && invocation.unknown_flags.is_empty()
        && !scanned.has(&["--next"])
        && words.iter().all(|word| word.as_literal().is_some())
        && scanned.operands.len() + scanned.values_of(&["--url"]).len() == 1
        && scanned
            .operands
            .iter()
            .map(|(_, word)| *word)
            .chain(
                scanned
                    .values_of(&["--url"])
                    .into_iter()
                    .map(|(_, word)| word),
            )
            .all(|word| {
                word.as_literal().is_some_and(|url| {
                    parse_network_endpoint_operand(url).is_some()
                        && !url.contains(['{', '}', '[', ']'])
                        && (!scanned.has(&["--form"])
                            || if let Some((scheme, _)) = url.split_once("://") {
                                scheme.eq_ignore_ascii_case("http")
                                    || scheme.eq_ignore_ascii_case("https")
                            } else {
                                !url.contains([':', '@'])
                                    && !["ftp.", "dict.", "ldap.", "imap.", "pop3.", "smtp."]
                                        .iter()
                                        .any(|prefix| url.to_ascii_lowercase().starts_with(prefix))
                            })
                })
            })
        && scanned
            .flags
            .iter()
            .filter(|flag| {
                CURL_UPLOAD_FLAGS.contains(&flag.option.name) || flag.option.name == "--upload-file"
            })
            .count()
            <= 1
        && scanned
            .flags
            .iter()
            .filter(|flag| matches!(flag.option.name, "--output" | "--remote-name"))
            .count()
            <= 1
        && scanned.flags.iter().all(|flag| match flag.option.name {
            "--silent" | "--show-error" | "--fail" | "--location" | "--insecure"
            | "--remote-name" => true,
            // Whichever of these and `-H @-` reads stdin first sends it.
            "--data" | "--data-binary" | "--data-ascii" | "--json" | "--data-urlencode"
            | "--url-query" => flag.value.as_ref().and_then(Word::as_literal).is_some(),
            "--form" => flag
                .value
                .as_ref()
                .and_then(Word::as_literal)
                .and_then(|value| value.split_once('='))
                .is_some_and(|(name, value)| {
                    // This is the unquoted file-list grammar also used by
                    // at_file_read; MIME controls and escaped names need their
                    // own parser before their selected reads can be certified.
                    !name.is_empty()
                        && !value.contains([';', '"', '\\', '\n', '\r'])
                        && value
                            .strip_prefix('@')
                            .or_else(|| value.strip_prefix('<'))
                            .is_some_and(|files| {
                                (value.starts_with('@') || !files.contains(','))
                                    && files
                                        .split(',')
                                        .all(|file| !file.is_empty() && file.trim() == file)
                                    && (!files.split(',').any(curl_file_is_stdin)
                                        || curl_file_is_stdin(files))
                            })
                }),
            // curl sends each line of a header file, or of its standard
            // input, as a request header.
            "--header" => flag
                .value
                .as_ref()
                .and_then(Word::as_literal)
                .and_then(|value| value.strip_prefix('@'))
                .is_some_and(|file| !file.is_empty()),
            "--upload-file" | "--output" | "--url" => flag
                .value
                .as_ref()
                .and_then(Word::as_literal)
                .is_some_and(|value| !value.is_empty()),
            _ => false,
        });
    // The printed format is all of stdin only when nothing else reads it
    // first and the scan understood every argument.
    let stdin_printed = write_out_reads_stdin(scanned).then(|| {
        let shared = stdin_upload
            || transfers.iter().any(|transfer| transfer.upload_stdin)
            || scanned.flags.iter().any(|flag| {
                matches!(flag.option.name, "--config" | "--cookie")
                    && flag
                        .value
                        .as_ref()
                        .and_then(Word::as_literal)
                        .is_some_and(curl_file_is_stdin)
            });
        if shared || !invocation.issues.is_empty() || !invocation.unknown_flags.is_empty() {
            effinterp_proto::CausalAssurance::Conservative
        } else {
            effinterp_proto::CausalAssurance::Exact
        }
    });
    CurlFlowInfo {
        assurance: if audited {
            effinterp_proto::CausalAssurance::Exact
        } else {
            effinterp_proto::CausalAssurance::Conservative
        },
        stdin_upload,
        stdin_printed,
        body_read_arguments,
        body_value_arguments: value_scanned
            .values_of(CURL_UPLOAD_FLAGS)
            .into_iter()
            .map(|(index, _)| index)
            .collect(),
        header_arguments,
        header_read_arguments,
        config_arguments,
        output_value_arguments: value_scanned
            .values_of(&["--output", "--output-dir"])
            .into_iter()
            .map(|(index, _)| index)
            .collect(),
        local_file_arguments,
        trace: trace_inputs(
            value_scanned,
            &sent_arguments.whole,
            stdin_upload || transfers.iter().any(|transfer| transfer.upload_stdin),
        ),
        sent_arguments,
        transfers,
    }
}

/// A single HTTPS request whose only computed input is its authentication
/// header. Explicit options that may reroute, log or copy the header leave
/// the use uncertified. `expanded` gives the header word an argument held
/// before a host environment value was expanded into it
/// (`host_environment_header`), which counts as computed.
fn authentication_header(
    scanned: CurlArgs<'_>,
    url: &Word,
    expanded: impl Fn(u32, &str) -> Option<Word>,
) -> Option<(u32, &'static str)> {
    if !certifiable_https_url(url.as_literal()?) {
        return None;
    }
    let mut authentication = None;
    let mut follows_redirects = false;
    for flag in scanned.flags {
        let value = flag.value.as_ref();
        let literal = value.and_then(Word::as_literal);
        match flag.option.name {
            "--silent" | "--show-error" | "--fail" | "--compressed" | "--head" => {}
            "--location" => follows_redirects = flag.enabled,
            "--header" => {
                let expanded = flag
                    .value_index
                    .zip(literal)
                    .and_then(|(index, text)| expanded(index, text));
                let value = expanded.as_ref().or(value)?;
                if let Some(literal) = value.as_literal() {
                    if !plain_literal_header(literal) {
                        return None;
                    }
                    continue;
                }
                let kind = authentication_header_kind(value)?;
                if authentication.replace((flag.value_index?, kind)).is_some() {
                    return None;
                }
            }
            "--url" | "--request" | "--user" | "--aws-sigv4" if literal.is_some() => {}
            "--data-raw" | "--data" | "--data-binary" | "--data-ascii" | "--json"
                if literal.is_some_and(|text| {
                    flag.option.name == "--data-raw" || !text.starts_with('@')
                }) => {}
            _ => return None,
        }
    }
    // curl withholds Authorization on cross-origin redirects. Other
    // application-defined headers do not get that treatment.
    authentication.filter(|(_, kind)| !follows_redirects || matches!(*kind, "bearer" | "token"))
}

impl CommandModel for Curl {
    fn domains(&self) -> &'static [&'static str] {
        &[
            "credential",
            "environment",
            "filesystem",
            "network",
            "process",
        ]
    }

    fn id(&self) -> &'static str {
        "net/curl@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        // curlie runs curl with the options it is given.
        &["curl", "curlie"]
    }

    /// The file an `@FILE` value reads, as `-d @/dev/stdin` reads standard
    /// input: the file part names a descriptor when it is a descriptor path.
    fn descriptor_operands(&self, argv: &[Word]) -> Vec<(u32, Word)> {
        let invocation = options::scan(argv);
        let all = invocation.all();
        let flags = all
            .flags
            .iter()
            .filter_map(|flag| Some((flag.value_index?, flag.option.name, flag.value.as_ref()?)));
        let operands = all
            .operands
            .iter()
            .map(|&(index, value)| (index, "--url", value));
        flags
            .chain(operands)
            .filter_map(|(index, option, value)| {
                let offset = option_effects::at_input_offset(option, value.literal_prefix())?;
                Some((
                    index,
                    crate::models::args::strip_literal_prefix(value, offset),
                ))
            })
            .collect()
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let invocation = options::scan(ctx.argv);
        let all = invocation.all();
        let value_indices = ctx.tracks_host_context_environment();
        for &(index, option, reason) in &invocation.issues {
            option_boundary(builder, ctx, model_node, index, option, reason);
        }
        default_config_read(builder, ctx, model_node, invocation.default_config_disabled);
        for &(index, value) in all.operands {
            if let Some(offset) = option_effects::at_input_offset("--url", value.literal_prefix()) {
                option_effects::at_input(builder, ctx, model_node, index, value, offset);
                option_boundary(
                    builder,
                    ctx,
                    model_node,
                    index,
                    options::url_option(),
                    "the URL list supplies the destinations and output filenames",
                );
            }
        }
        if invocation.display {
            for flag in all.flags {
                parse_time_option(builder, ctx, model_node, flag, false);
                if flag.option.name == "--config"
                    && let (Some(index), Some(value)) = (flag.value_index, flag.value.as_ref())
                {
                    if !value.as_literal().is_some_and(curl_file_is_stdin) {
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
                    curl_config_boundary(builder, model_node, index, value);
                }
            }
        } else {
            let assurance = curl_flow_info(ctx.argv).assurance;
            for flag in all.flags.iter().filter(|flag| flag.option.name == "--next") {
                if all.has(CURL_UPLOAD_FLAGS) || all.has(&["--header"]) {
                    option_boundary(
                        builder,
                        ctx,
                        model_node,
                        flag.index,
                        flag.option,
                        "stream and captured argument associations across transfers are conservative",
                    );
                }
            }
            for transfer in invocation.transfers() {
                Self::apply_transfer(
                    builder,
                    ctx,
                    model_node,
                    transfer.with_value_indices(value_indices),
                    assurance,
                    all.last("--disable")
                        .map(|_| invocation.default_config_disabled),
                );
            }
            for flag in all.flags.iter().filter(|flag| flag.option.global_file()) {
                option_effect(builder, ctx, model_node, all, flag);
            }
            emit_trace(builder, ctx, model_node, all);
        }
        // A file redirected onto curl's standard input is then its program
        // input, as the file the option could name instead would be.
        if curl_reads_stdin(all, !invocation.display) {
            builder.note_stdin_consumed();
        }
        fs_full_no_spawn(builder);
        declare_full_network_coverage(builder);
        unrecognized_arguments_boundary(
            builder,
            model_node,
            &["filesystem", "network"],
            &invocation.unknown_flags,
        );
    }
}

impl Curl {
    fn apply_transfer(
        builder: &mut PlanBuilder,
        ctx: &InvocationCtx,
        model_node: ProvenanceRef,
        scanned: CurlArgs<'_>,
        transfer_assurance: effinterp_proto::CausalAssurance,
        default_config_disabled: Option<bool>,
    ) {
        // Headers read from a file carry that file's bytes to the server as
        // surely as a body does.
        let uploading = scanned.has(CURL_UPLOAD_FLAGS)
            || scanned
                .values_of(&["--header"])
                .iter()
                .any(|(_, value)| value.literal_prefix().starts_with('@'));
        let remote_header_name = scanned.has(&["--remote-header-name"]);
        let no_clobber = scanned.last("--clobber").is_some_and(|flag| !flag.enabled);
        let urls = transfer_urls(scanned);
        let outputs = output_flags(scanned);
        for flag in scanned
            .flags
            .iter()
            .filter(|flag| !flag.option.global_file())
        {
            option_effect(builder, ctx, model_node, scanned, flag);
        }
        // An empty -T takes a slot but selects no upload. Surplus slots
        // have no URL, so curl never opens their files.
        let uploads: Vec<_> = upload_flags(scanned)
            .take(urls.len())
            .map(|flag| {
                let Some(value) = flag.value.as_ref().and_then(Word::nonempty) else {
                    return (false, None);
                };
                let index = scanned.value_argument(flag);
                let read = if upload_uses_stdin(&value) {
                    None
                } else if !scanned.has(&["--globoff"])
                    && value.parts.iter().any(
                        |part| matches!(part, WordPart::Literal(text) if text.contains(['[', '{'])),
                    )
                {
                    option_boundary(
                        builder,
                        ctx,
                        model_node,
                        index,
                        flag.option,
                        "curl expands this upload operand into filenames",
                    );
                    None
                } else {
                    operand_effect(
                        builder,
                        ctx,
                        model_node,
                        index,
                        &value,
                        "filesystem.read",
                        program_input_attrs(),
                    )
                };
                (true, read)
            })
            .collect();

        let mut stdin_cookie = false;
        for (index, value) in scanned.values_of(&["--cookie"]) {
            if value.as_literal().is_some_and(curl_file_is_stdin) {
                stdin_cookie = true;
            } else if value
                .as_literal()
                .is_none_or(|t| !t.is_empty() && !t.contains('='))
            {
                operand_effect(
                    builder,
                    ctx,
                    model_node,
                    index,
                    value,
                    "filesystem.read",
                    Default::default(),
                );
            }
        }
        // Files curl opens as program input: a config file (`-K`/`--config`),
        // an `@file` header, and a `.netrc` credential store. curl reads their
        // bytes to configure or authenticate the request, so a secret named
        // here is disclosed even though it is not the request body.
        let mut config_reads = Vec::new();
        let mut stdin_config = false;
        for flag in scanned
            .flags
            .iter()
            .filter(|flag| matches!(flag.option.name, "--config" | "--netrc-file"))
        {
            let (Some(index), Some(value)) = (flag.value_index, flag.value.as_ref()) else {
                continue;
            };
            let is_config = flag.option.name == "--config";
            if !is_config
                && scanned
                    .last("--netrc-file")
                    .is_some_and(|last| !std::ptr::eq(last, flag))
            {
                continue;
            }
            if is_config && value.as_literal().is_some_and(curl_file_is_stdin) {
                stdin_config = true;
            } else {
                let read = operand_effect(
                    builder,
                    ctx,
                    model_node,
                    index,
                    value,
                    "filesystem.read",
                    program_input_attrs(),
                );
                // A computed config name carries its own value into the
                // read, not file bytes; only a named file is followed out.
                if is_config && value.as_literal().is_some() {
                    config_reads.push(read);
                }
            }
        }
        // `--netrc`/`--netrc-optional` authenticate from the user's `~/.netrc`.
        // An unknown HOME stays symbolic so the host can be asked for it.
        let mut netrc_read = None;
        let netrc = match ctx.environment_value("HOME") {
            Some(ResourceExpr::Literal { value }) if value.starts_with('/') => {
                Some(ctx.resolve_fs_word(&Word::literal(crate::paths::join_cwd(&value, ".netrc"))))
            }
            None if !ctx.nest.current_environment_unsets().contains("HOME") => {
                Some(ResourceExpr::Join {
                    parts: vec![
                        ResourceExpr::Environment {
                            name: "HOME".into(),
                        },
                        ResourceExpr::Literal {
                            value: "/.netrc".into(),
                        },
                    ],
                })
            }
            _ => None,
        };
        if scanned.has(&["--netrc", "--netrc-optional"])
            && !scanned.has(&["--netrc-file"])
            && let Some(resource) = netrc
        {
            let mut provenance = vec![model_node];
            if let Some(input) = ctx.nest.current_environment_node("HOME") {
                provenance.push(input);
            }
            netrc_read = builder.effect(Effect {
                id: Default::default(),
                operation: Operation::new("filesystem.read"),
                resource,
                attributes: program_input_attrs(),
                modality: Modality::MustOnSuccess,
                request_assurance: effinterp_proto::RequestAssurance::Conservative,
                realm: effinterp_proto::ExecutionRealm::Host,
                condition: None,
                execution: Default::default(),
                provenance,
            });
        }

        let output_writes: Vec<_> = outputs
            .iter()
            .take(urls.len())
            .enumerate()
            .map(|(position, flag)| {
                let value = flag.value.as_ref()?;
                if names_stdout(value.as_literal()) {
                    return None;
                }
                let index = scanned.value_argument(flag);
                let path = output_path(builder, ctx, model_node, scanned, value);
                create_output_dirs(builder, ctx, model_node, scanned, &path);
                let base = match path.as_literal() {
                    Some(path)
                        if ctx.cwd.is_some_and(|cwd| {
                            cwd.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                                && matches!(cwd.as_bytes().get(1..3), Some(b":\\" | b":/"))
                        }) && path.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                            && matches!(path.as_bytes().get(1..3), Some(b":\\" | b":/")) =>
                    {
                        effinterp_proto::filesystem_path(
                            path,
                            None,
                            effinterp_proto::PathPlatform::Windows,
                        )
                    }
                    _ => ctx.resolve_fs_content_word(&path),
                };
                let (_, url) = urls[position];
                let glob_template = !scanned.has(&["--globoff"])
                    && url.as_literal().is_some_and(|url| url.contains(['[', '{']))
                    && path.as_literal().is_some_and(curl_filename_template);
                let base = if glob_template {
                    ResourceExpr::Property {
                        base: Box::new(base),
                        name: "curl_glob_output_filename".into(),
                    }
                } else {
                    base
                };
                let resource = curl_download_destination(builder, base, false, no_clobber);
                let mut attributes = curl_download_attributes(false, no_clobber);
                if (glob_template
                    || no_clobber && matches!(resource, ResourceExpr::Property { .. }))
                    && file_url(url).is_none()
                    && let Some(directory) = curl_output_parent(&path)
                {
                    attributes.extend(unnamed_download_attrs(
                        builder,
                        ctx,
                        Some(&directory),
                        false,
                    ));
                    if let Some(template) = path.as_literal()
                        && let Some(globs) =
                            filename_globs::filename_globs(url, Some(template), no_clobber)
                    {
                        attributes
                            .insert(effinterp_proto::UNNAMED_DOWNLOAD_NAME_GLOBS.into(), globs);
                    }
                }
                fs_arg_effect(
                    builder,
                    ctx,
                    model_node,
                    index,
                    &path,
                    "filesystem.write",
                    resource,
                    attributes,
                )
            })
            .collect();
        if let Some(flag) = scanned.last("--cookie-jar")
            && let Some(value) = flag.value.as_ref()
            && !names_stdout(value.as_literal())
        {
            operand_effect(
                builder,
                ctx,
                model_node,
                scanned.value_argument(flag),
                value,
                "filesystem.write",
                Default::default(),
            );
        }

        let mut request_attrs: Attrs = Attrs::new();
        if let Some(disabled) = default_config_disabled {
            request_attrs.insert("default_config_disabled".into(), AttrValue::Bool(disabled));
        }
        if let Some(method) = scanned
            .value_of(&["--request"])
            .and_then(|w| w.as_literal())
        {
            request_attrs.insert("method".into(), AttrValue::String(method.to_string()));
        } else if scanned.has(&["--head"]) {
            request_attrs.insert("method".into(), AttrValue::String("HEAD".to_string()));
        } else if scanned.has(&["--get"]) {
            request_attrs.insert("method".into(), AttrValue::String("GET".to_string()));
        }
        for (option, attribute, inverted) in [
            ("--insecure", "tls_verify_peer", true),
            ("--proxy-insecure", "proxy_tls_verify_peer", true),
            ("--doh-insecure", "doh_tls_verify_peer", true),
            (
                "--disallow-username-in-url",
                "disallow_username_in_url",
                false,
            ),
        ] {
            if let Some(flag) = scanned.last(option) {
                request_attrs.insert(attribute.into(), AttrValue::Bool(flag.enabled ^ inverted));
            }
        }
        if let Some(flag) = scanned.last("--location") {
            request_attrs.insert("follow_redirects".into(), AttrValue::Bool(flag.enabled));
        }
        if scanned.has(&["--aws-sigv4"]) {
            request_attrs.insert("aws_sigv4".into(), AttrValue::Bool(true));
        }
        if let Some(index) = scanned.last("--user").and_then(|flag| flag.value_index) {
            request_attrs.insert(
                "user_credentials_argument".into(),
                AttrValue::Int(index.into()),
            );
        }
        if names_stdout(
            scanned
                .value_of(&["--etag-save"])
                .and_then(Word::as_literal),
        ) {
            request_attrs.insert("etag_output".into(), AttrValue::String("stdout".into()));
        }
        let method_flags = scanned
            .flags
            .iter()
            .filter(|flag| matches!(flag.option.name, "--request"))
            .collect::<Vec<_>>();
        let standard_target = scanned.flags.iter().all(|flag| {
            !flag.enabled
                || !matches!(flag.option.class, Class::Route)
                || matches!(flag.option.name, "--url" | "--location")
        }) && !scanned.has(&["--request-target"]);
        let delete_request = standard_target
            && method_flags.len() == 1
            && method_flags[0].value.as_ref().and_then(Word::as_literal) == Some("DELETE")
            && urls.len() == 1
            && !scanned.has(&["--head", "--config", "--location", "--retry"]);
        let forge_delete_attributes = delete_request
            .then(|| {
                let url = urls[0].1.as_literal()?;
                if url.contains(['{', '}', '[', ']']) {
                    return None;
                }
                let ResourceIdentity::NetworkEndpoint {
                    host,
                    scheme: Some(scheme),
                    port: None,
                    path: Some(path),
                } = parse_network_endpoint_operand(url)?
                else {
                    return None;
                };
                (scheme.eq_ignore_ascii_case("https"))
                    .then(|| {
                        crate::models::registry::forge_repository_delete_attributes(&host, &path)
                    })
                    .flatten()
            })
            .flatten();
        // One request to a Vault HTTP API KV destroy route: a DELETE of
        // `/v1/<mount>/metadata/<secret>`, or a POST or PUT of a body to
        // `/v1/<mount>/destroy/<secret>`; without a body naming versions
        // Vault destroys nothing. curl sends a body with POST when `-X` names
        // no method. The route alone does not name Vault: Consul and other
        // APIs share `/v1/<name>/destroy/...`. The request must also carry a
        // Vault header or go to `$VAULT_ADDR`, the address Vault's own tools
        // read: an unknown value in the URL, or a known one it starts with.
        let body = scanned.has(&[
            "--data",
            "--data-binary",
            "--data-ascii",
            "--data-raw",
            "--data-urlencode",
            "--json",
        ]) && !scanned.has(&["--get", "--upload-file", "--form", "--form-string"]);
        let method = match method_flags[..] {
            [flag] => flag.value.as_ref().and_then(Word::as_literal),
            [] if body => Some("POST"),
            _ => None,
        };
        let vault_header = scanned.values_of(&["--header"]).iter().any(|(_, value)| {
            value
                .literal_prefix()
                .split_once(':')
                .is_some_and(|(name, _)| {
                    ["X-Vault-Token", "X-Vault-Namespace", "X-Vault-Request"]
                        .iter()
                        .any(|vault| name.trim().eq_ignore_ascii_case(vault))
                })
        });
        let vault_destroy = (standard_target
            && urls.len() == 1
            && !scanned.has(&["--head", "--config", "--location", "--retry"]))
        .then(|| {
            let delete = match method? {
                "DELETE" => true,
                "POST" | "PUT" if body => false,
                _ => return None,
            };
            let path = match urls[0].1.parts.as_slice() {
                [WordPart::Env(name), WordPart::Literal(rest)] if name == "VAULT_ADDR" => {
                    rest.clone()
                }
                [WordPart::Literal(url)]
                    if vault_header
                        || matches!(
                            ctx.environment_value("VAULT_ADDR"),
                            Some(ResourceExpr::Literal { value })
                                if !value.trim_end_matches('/').is_empty()
                                    && url.strip_prefix(value.trim_end_matches('/'))
                                        .is_some_and(|rest| rest.starts_with('/'))
                        ) =>
                {
                    if url.contains(['{', '}', '[', ']']) {
                        return None;
                    }
                    let ResourceIdentity::NetworkEndpoint {
                        scheme,
                        path: Some(path),
                        ..
                    } = parse_network_endpoint_operand(url)?
                    else {
                        return None;
                    };
                    if scheme.is_some_and(|scheme| {
                        !scheme.eq_ignore_ascii_case("http")
                            && !scheme.eq_ignore_ascii_case("https")
                    }) {
                        return None;
                    }
                    path
                }
                _ => return None,
            };
            if path.contains(['{', '}', '[', ']']) {
                return None;
            }
            let path = path.split(['?', '#']).next()?.strip_prefix("/v1/")?;
            crate::models::credential::vault_kv_destroy_target(path, delete)
                .map(|target| (target, delete))
        })
        .flatten();
        if let Some((target, delete)) = vault_destroy {
            crate::models::credential::vault_http_destroy(builder, ctx, model_node, target, delete);
        }
        // One PATCH of GitHub's ref route updates a ref. A body read from a
        // file or config, sent as a form, or moved to the query is not read
        // here, so its force stays unknown. A POST to an Elasticsearch delete
        // route takes its body the same way.
        if standard_target && method == Some("DELETE") && urls.len() == 1 {
            crate::models::datastore::elasticsearch_index_delete(builder, ctx, model_node, urls[0]);
        }
        if standard_target && matches!(method, Some("PATCH" | "POST")) && urls.len() == 1 {
            let bodies = scanned
                .flags
                .iter()
                .filter(|flag| {
                    matches!(
                        flag.option.name,
                        "--data" | "--data-binary" | "--data-ascii" | "--data-raw" | "--json"
                    )
                })
                .collect::<Vec<_>>();
            let unread_body = scanned.has(&[
                "--get",
                "--config",
                "--data-urlencode",
                "--form",
                "--form-string",
                "--upload-file",
            ]);
            // curl joins several bodies with `&` and reads an `@file` body
            // from that file; only `--data-raw` sends a leading `@` as text.
            let body = match bodies.as_slice() {
                [flag] if !unread_body => flag.value.as_ref().filter(|value| {
                    flag.option.name == "--data-raw" || !value.literal_prefix().starts_with('@')
                }),
                _ => None,
            };
            if method == Some("POST") {
                crate::models::datastore::elasticsearch_post_delete(
                    builder, ctx, model_node, urls[0], body,
                );
            } else if unread_body || !bodies.is_empty() {
                crate::models::gh_refs::curl_ref_request(builder, ctx, model_node, urls[0], body);
            }
        }
        if let [(.., url)] = urls.as_slice()
            && let Some((index, kind)) = authentication_header(scanned, url, |index, value| {
                host_environment_header(builder, ctx, index, value)
            })
        {
            request_attrs.insert(
                "authentication_argument".into(),
                AttrValue::Int(index.into()),
            );
            request_attrs.insert(
                "authentication_header".into(),
                AttrValue::String(kind.into()),
            );
        }
        let mut configured_requests = Vec::new();
        for (position, (index, url)) in urls.iter().enumerate() {
            let output = outputs.get(position).copied();
            let remote = remote_output(scanned, output, *index);
            let downloading = remote
                || output.is_some_and(|flag| {
                    flag.option.name == "--output"
                        && flag
                            .value
                            .as_ref()
                            .is_some_and(|value| !names_stdout(value.as_literal()))
                });
            let (file_upload, upload_read) = uploads.get(position).copied().unwrap_or_default();
            let operation = if uploading || file_upload {
                "network.upload"
            } else if downloading {
                "network.download"
            } else {
                "network.request"
            };
            let endpoint = match file_url(url) {
                Some(FileUrl::Foreign) => {
                    let arg = arg_node(builder, ctx, *index);
                    builder.boundary(Boundary {
                        reason: BoundaryReason::UNRESOLVED_TRANSFER_TARGET,
                        class: BoundaryClass::Unresolved,
                        scope: BoundaryScope::Invocation,
                        affected_resource: None,
                        callee: None,
                        domains: vec![Domain::new("filesystem"), Domain::new("network")],
                        provenance: vec![arg, model_node],
                        limit: None,
                        detail: Some(format!(
                            "file URL names a non-local authority (arg {index})"
                        )),
                    });
                    continue;
                }
                Some(FileUrl::Local(path)) => {
                    local_file_effect(builder, ctx, model_node, *index, &path, file_upload)
                }
                None => {
                    let resource = http_transfer_endpoint_expr(url);
                    configured_requests.push((*index, resource.clone()));
                    if let Some(mut attributes) = forge_delete_attributes.clone() {
                        attributes.extend(request_attrs.clone());
                        let arg = arg_node(builder, ctx, *index);
                        builder.effect(Effect {
                            id: Default::default(),
                            operation: Operation::new("network.delete_request"),
                            resource,
                            attributes,
                            modality: Modality::MustOnSuccess,
                            request_assurance: effinterp_proto::RequestAssurance::Exact,
                            realm: effinterp_proto::ExecutionRealm::Host,
                            condition: None,
                            execution: Default::default(),
                            provenance: vec![arg, model_node],
                        })
                    } else {
                        let request = arg_effect(
                            builder,
                            ctx,
                            model_node,
                            *index,
                            if delete_request {
                                "network.delete_request"
                            } else {
                                operation
                            },
                            resource.clone(),
                            request_attrs.clone(),
                        );
                        // curl sends the login of a `.netrc` entry that
                        // matches this host. Whether one matches is not
                        // established, so the credential upload is a May
                        // effect of its own beside the request.
                        if netrc_read.is_some() {
                            let upload = arg_effect(
                                builder,
                                ctx,
                                model_node,
                                *index,
                                "network.upload",
                                resource,
                                Attrs::from([(
                                    "purpose".into(),
                                    AttrValue::String("authentication".into()),
                                )]),
                            );
                            record_http_transfer(
                                builder,
                                netrc_read,
                                upload,
                                effinterp_proto::CausalAssurance::Conservative,
                            );
                        }
                        request
                    }
                }
            };
            if remote {
                let basename = url_basename(url);
                let remote_glob = !scanned.has(&["--globoff"])
                    && basename
                        .as_ref()
                        .is_some_and(|name| name.contains(['[', '{']));
                let dest_word = basename.as_ref().map_or_else(
                    || Word::literal("."),
                    |name| {
                        output_path(builder, ctx, model_node, scanned, &Word::literal(name))
                            .into_owned()
                    },
                );
                let base = if remote_glob {
                    ResourceExpr::Property {
                        base: Box::new(ctx.resolve_fs_content_word(&dest_word)),
                        name: "curl_glob_remote_filename".into(),
                    }
                } else if basename.is_some() {
                    ctx.resolve_fs_content_word(&dest_word)
                } else {
                    unresolved_resource("filesystem")
                };
                create_output_dirs(builder, ctx, model_node, scanned, &dest_word);
                let dest = curl_download_destination(builder, base, remote_header_name, no_clobber);
                let mut attributes = curl_download_attributes(remote_header_name, no_clobber);
                if endpoint.is_some_and(|slot| {
                    builder.effect_operation(slot as usize) == Some("network.download")
                }) && (remote_glob
                    || basename.is_none()
                    || remote_header_name
                    || no_clobber && matches!(dest, ResourceExpr::Property { .. }))
                {
                    attributes.extend(unnamed_download_attrs(
                        builder,
                        ctx,
                        scanned
                            .last("--output-dir")
                            .and_then(|flag| flag.value.as_ref())
                            .filter(|word| word.as_literal() != Some("")),
                        false,
                    ));
                    if !remote_header_name
                        && !scanned.has(&["--globoff"])
                        && let Some(globs) = filename_globs::filename_globs(url, None, no_clobber)
                    {
                        attributes
                            .insert(effinterp_proto::UNNAMED_DOWNLOAD_NAME_GLOBS.into(), globs);
                    }
                }
                let written = fs_arg_effect(
                    builder,
                    ctx,
                    model_node,
                    *index,
                    &dest_word,
                    "filesystem.write",
                    dest,
                    attributes,
                );
                record_http_transfer(builder, endpoint, written, transfer_assurance);
            } else if downloading {
                record_http_transfer(
                    builder,
                    endpoint,
                    output_writes.get(position).copied().flatten(),
                    transfer_assurance,
                );
            }
            record_http_transfer(
                builder,
                upload_read,
                endpoint,
                effinterp_proto::CausalAssurance::Conservative,
            );
        }

        // A config's options (`header`, `user`, `data`) go out with each
        // request. Which ones it holds is not read, so its bytes reach the
        // host as a May upload, from the named file or from stdin.
        for (index, resource) in configured_requests {
            if stdin_cookie {
                arg_effect(
                    builder,
                    ctx,
                    model_node,
                    index,
                    "network.upload",
                    resource.clone(),
                    Attrs::from([
                        ("purpose".into(), AttrValue::String("cookie".into())),
                        ("input".into(), AttrValue::String("stdin".into())),
                    ]),
                );
            }
            let sources = config_reads
                .iter()
                .copied()
                .filter(Option::is_some)
                .chain(stdin_config.then_some(None));
            for read in sources {
                let mut attributes =
                    Attrs::from([("purpose".into(), AttrValue::String("configuration".into()))]);
                if read.is_none() {
                    attributes.insert("input".into(), AttrValue::String("stdin".into()));
                }
                let upload = arg_effect(
                    builder,
                    ctx,
                    model_node,
                    index,
                    "network.upload",
                    resource.clone(),
                    attributes,
                );
                record_http_transfer(
                    builder,
                    read,
                    upload,
                    effinterp_proto::CausalAssurance::Conservative,
                );
            }
        }
        for (index, value) in scanned.values_of(&["--config"]) {
            curl_config_boundary(builder, model_node, index, value);
        }
    }
}

fn emit_trace(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    scanned: CurlArgs<'_>,
) {
    match trace_destination(scanned) {
        Ok(Some((index, CurlTraceOutput::File(path)))) => {
            let mut attributes = program_output_attrs();
            attributes.insert("trace".into(), AttrValue::Bool(true));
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
        Err(flag) => option_boundary(
            builder,
            ctx,
            model_node,
            flag.value_index.unwrap_or(flag.index),
            flag.option,
            "the trace destination is not established",
        ),
        _ => {}
    }
}

/// A config/input file can introduce URLs and outputs the static analysis
/// cannot see.
fn curl_config_boundary(
    builder: &mut PlanBuilder,
    model_node: ProvenanceRef,
    index: u32,
    value: &Word,
) {
    let shown = value.as_literal().unwrap_or("<dynamic>");
    builder.boundary(Boundary {
        reason: BoundaryReason::UNREAD_CONFIG,
        class: BoundaryClass::Unmodeled,
        scope: BoundaryScope::Invocation,
        affected_resource: None,
        callee: None,
        domains: vec![Domain::new("filesystem"), Domain::new("network")],
        provenance: vec![model_node],
        limit: None,
        detail: Some(format!(
            "curl {option}options loaded from {shown:?} (arg {index})",
            option = if index == 0 {
                "default config "
            } else {
                "--config "
            }
        )),
    });
}
