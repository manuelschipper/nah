use std::collections::BTreeSet;

use effinterp_proto::{AttrValue, ProvenanceRef};

use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, scan_with_value_indices};
use crate::models::common::{Attrs, arg_effect, program_input_attrs, unnamed_download_attrs};
use crate::models::{CommandModel, InvocationCtx};
use crate::resource_transfer::TransferBinding;
use crate::word::Word;

use super::http_transfer::{
    SentArguments, authentication_header_kind, certifiable_https_url, host_environment_header,
};

/// Add the file reads from HTTPie and xh request items to the registered HTTP model.
pub(in crate::models) fn with_httpie_request_item_files(
    owner: Box<dyn CommandModel>,
) -> Box<dyn CommandModel> {
    Box::new(HttpieRequestItemFiles { owner })
}

struct HttpieRequestItemFiles {
    owner: Box<dyn CommandModel>,
}

impl CommandModel for HttpieRequestItemFiles {
    fn domains(&self) -> &'static [&'static str] {
        self.owner.domains()
    }

    fn id(&self) -> &'static str {
        self.owner.id()
    }

    fn command_names(&self) -> &'static [&'static str] {
        self.owner.command_names()
    }

    fn declaration_digest(&self) -> Option<&str> {
        self.owner.declaration_digest()
    }

    fn matches_subcommand(&self, argv: &[Word], name: &str) -> bool {
        self.owner.matches_subcommand(argv, name)
    }

    fn causal_bindings(&self, argv: &[Word]) -> Vec<crate::models::ModelCausalBinding> {
        self.owner.causal_bindings(argv)
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        // HTTPie and xh print their help or version for a whole `--help` or
        // `--version` word and send nothing. After an option that takes a
        // value, argparse instead refuses that option for want of one.
        let words = ctx
            .argv
            .iter()
            .map_while(|word| word.as_literal().filter(|word| *word != "--"))
            .collect::<Vec<_>>();
        if words.windows(2).any(|pair| {
            matches!(pair[1], "--help" | "--version") && !HTTPIE_VALUE_FLAGS.contains(&pair[0])
        }) {
            return;
        }
        let start = builder.effects_len();
        // The document's one positional is the URL, so it reads a METHOD word
        // as the URL and a request item as an operand it does not know; it is
        // given the argv without them (this owner reads the items). A symbolic
        // word before the METHOD might be the URL, so it is then left as it is.
        let mut omitted = httpie_request_items(ctx.argv)
            .into_iter()
            .map(|(index, _)| index)
            .collect::<BTreeSet<_>>();
        if let (operands, true) = httpie_operands(ctx.argv)
            && ctx.argv[1..operands[0].0]
                .iter()
                .all(|word| word.as_literal().is_some())
        {
            omitted.insert(operands[0].0);
        }
        match omitted.is_empty() {
            false => {
                let argv = ctx
                    .argv
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| !omitted.contains(index))
                    .map(|(_, word)| word.clone())
                    .collect::<Vec<_>>();
                let provenance = (0..ctx.argv.len())
                    .filter(|index| !omitted.contains(index))
                    .map(|index| ctx.argv_provenance_at(builder, index))
                    .collect::<Vec<_>>();
                let ctx = InvocationCtx {
                    argv: &argv,
                    stdin: ctx.stdin,
                    argv_provenance: Some(&provenance),
                    cwd: ctx.cwd,
                    cwd_resource: ctx.cwd_resource.clone(),
                    runtime_cwd: ctx.runtime_cwd,
                    scope: ctx.scope,
                    cwd_node: ctx.cwd_node,
                    nest: ctx.nest,
                    depth: ctx.depth,
                    model_stack: ctx.model_stack.clone(),
                };
                self.owner.apply(builder, &ctx, model_node);
            }
            true => self.owner.apply(builder, ctx, model_node),
        }
        if let Some((argument, kind)) = httpie_authentication_item(builder, ctx) {
            for effect in start..builder.effects_len() {
                if matches!(
                    builder.effect_operation(effect),
                    Some("network.request" | "network.upload")
                ) {
                    builder.set_model_effect_attribute(
                        effect,
                        "authentication_argument",
                        AttrValue::Int(argument.into()),
                    );
                    builder.set_model_effect_attribute(
                        effect,
                        "authentication_header",
                        AttrValue::String(kind.into()),
                    );
                }
            }
        }
        let uploads = (start..builder.effects_len())
            .filter(|&index| builder.effect_operation(index) == Some("network.upload"))
            .collect::<Vec<_>>();
        if let Some(request) = (start..builder.effects_len())
            .find(|&index| builder.effect_operation(index) == Some("network.request"))
        {
            let args = scan_with_value_indices(
                ctx.argv,
                &FlagSpec {
                    allow_abbreviation: false,
                    known_flags: &[
                        "--download",
                        "-d",
                        "--body",
                        "-b",
                        "--follow",
                        "-F",
                        "--form",
                        "-f",
                        "--json",
                        "-j",
                    ],
                    value_flags: HTTPIE_VALUE_FLAGS,
                },
                true,
            );
            if let Some(mode) = args
                .flags
                .iter()
                .find(|flag| matches!(flag.name, "--download" | "-d"))
            {
                let output = args
                    .flags
                    .iter()
                    .rev()
                    .find(|flag| matches!(flag.name, "--output" | "-o"));
                let xh = ctx.argv[0].as_literal().is_some_and(|program| {
                    matches!(
                        program.rsplit(['/', '\\']).next(),
                        Some("xh" | "xhs" | "xh.exe" | "xhs.exe")
                    )
                });
                let destination = match output {
                    // With terminal stdout, the server's response names a local file.
                    None if !builder.stdout_redirected => {
                        Some((mode.index, crate::value::unresolved_resource("filesystem")))
                    }
                    // xh opens a path named '-' where HTTPie takes it as stdout.
                    Some(output) if xh => output
                        .value
                        .as_ref()
                        .zip(output.value_index)
                        .filter(|(value, _)| value.as_literal() == Some("-"))
                        .map(|(value, index)| (index, ctx.resolve_fs_word(value))),
                    _ => None,
                };
                let attributes = if output.is_none() {
                    unnamed_download_attrs(builder, ctx, None, false)
                } else {
                    Attrs::new()
                };
                if let Some((index, resource)) = destination
                    && let Some(write) = arg_effect(
                        builder,
                        ctx,
                        model_node,
                        index,
                        "filesystem.write",
                        resource,
                        attributes,
                    )
                {
                    builder.set_effect_string_attribute(request, "response_output", "file");
                    builder.transfer_binding(TransferBinding::new(request as u32, write));
                }
            }
        }
        if uploads.is_empty() {
            return;
        }
        for (index, path) in httpie_request_item_files(ctx.argv) {
            let Some(read) = crate::models::common::content_read_effect(
                builder,
                ctx,
                model_node,
                index as u32,
                &Word::literal(path),
                program_input_attrs(),
            ) else {
                continue;
            };
            for &upload in &uploads {
                builder.transfer_binding(TransferBinding::new(read, upload as u32));
            }
        }
    }
}

/// httpie and xh options that take the next word as their value.
const HTTPIE_VALUE_FLAGS: &[&str] = &[
    "-a",
    "--auth",
    "-A",
    "--auth-type",
    "-o",
    "--output",
    "-p",
    "--print",
    "-P",
    "--history-print",
    "-s",
    "--style",
    "--session",
    "--session-read-only",
    "--verify",
    "--cert",
    "--cert-key",
    "--cert-key-pass",
    "--ssl",
    "--ciphers",
    "--proxy",
    "--timeout",
    "--max-redirects",
    "--max-headers",
    "--pretty",
    "--format-options",
    "--boundary",
    "--raw",
    "--response-charset",
    "--response-mime",
    "--default-scheme",
    "--unix-socket",
    "--http-version",
    "--resolve",
    "--interface",
    "--bearer",
];

/// The operands of an httpie/xh invocation, by argv index, with their known
/// text (a computed word counts only as a URL whose known start has a
/// scheme), and whether the first is the METHOD. As httpie guesses: a word
/// before the URL is the METHOD, unless the word after it is a request item,
/// which makes that first word the URL. A word with a scheme (`https://…`) or httpie's
/// `:PORT` localhost shorthand is a URL, not a header item.
fn httpie_operands(argv: &[Word]) -> (Vec<(usize, &str)>, bool) {
    let mut operands = Vec::new();
    let mut index = 1;
    while index < argv.len() {
        // A word whose end the analysis does not know is still the URL when
        // its known start spells one.
        let Some(word) = argv[index]
            .as_literal()
            .or_else(|| Some(argv[index].literal_prefix()).filter(|prefix| prefix.contains("://")))
        else {
            index += 1;
            continue;
        };
        if argv[index].as_literal().is_some()
            && word.len() > 1
            && word.starts_with('-')
            && !word.starts_with("-@")
        {
            index += if HTTPIE_VALUE_FLAGS.contains(&word) {
                2
            } else {
                1
            };
            continue;
        }
        operands.push((index, word));
        index += 1;
    }
    let method = operands.len() > 1
        && operands[0]
            .1
            .chars()
            .all(|character| character.is_ascii_alphabetic())
        && (request_item_separator(operands[1].1).is_none()
            || operands[1].1.contains("://")
            || operands[1].1.starts_with(':'));
    (operands, method)
}

/// A request item's separator and its position: the first one in the item,
/// the longest at that position.
fn request_item_separator(item: &str) -> Option<(usize, &'static str)> {
    item.char_indices().find_map(|(at, _)| {
        [":=@", "=@", "==", ":=", "@", "=", ":"]
            .into_iter()
            .find(|separator| item[at..].starts_with(separator))
            .map(|separator| (at, separator))
    })
}

/// The files a literal httpie/xh invocation's request items send, by argv
/// index: `field=@file` and `field:=@file` embed a file's contents,
/// `field@file` uploads it as a form file, and a bare `@file` is the body.
/// Items follow the optional METHOD and the URL. Escaped separators are not
/// read.
fn httpie_request_item_files(argv: &[Word]) -> Vec<(usize, &str)> {
    let (operands, method) = httpie_operands(argv);
    operands
        .into_iter()
        .skip(if method { 2 } else { 1 })
        .filter(|(_, item)| !item.contains('\\'))
        .filter_map(|(index, item)| {
            let (at, separator) = request_item_separator(item)?;
            let path = &item[at + separator.len()..];
            let path = match separator {
                ":=@" | "=@" => path,
                // A form file may carry `;type=MIME` after its path.
                "@" => path.split(';').next().unwrap_or(path),
                _ => return None,
            };
            (!path.is_empty()).then_some((index, path))
        })
        .collect()
}

/// The request items of an httpie/xh invocation that follow its METHOD and
/// URL, by argv index, with each item's separator. A word whose text the
/// analysis does not know is an item when its known start holds a
/// separator. An escaped separator is not read, so its word stays an
/// operand nothing models.
fn httpie_request_items(argv: &[Word]) -> Vec<(usize, &'static str)> {
    let (operands, method) = httpie_operands(argv);
    let Some(&(url, _)) = operands.get(usize::from(method)) else {
        return Vec::new();
    };
    let mut items = Vec::new();
    let mut index = url + 1;
    while index < argv.len() {
        let word = &argv[index];
        let text = word.as_literal().unwrap_or(word.literal_prefix());
        if word.as_literal().is_some()
            && text.len() > 1
            && text.starts_with('-')
            && !text.starts_with("-@")
        {
            index += if HTTPIE_VALUE_FLAGS.contains(&text) {
                2
            } else {
                1
            };
            continue;
        }
        if !text.contains('\\')
            && let Some((_, separator)) = request_item_separator(text)
        {
            items.push((index, separator));
        }
        index += 1;
    }
    items
}

/// The words of an httpie/xh invocation whose own text the request sends:
/// the URL up to any fragment, and every data (`=`, `:=`), header (`:`)
/// and query (`==`) item. A file item (`@`, `=@`, `:=@`) sends that file,
/// which `httpie_request_item_files` reads.
pub(super) fn httpie_sent_arguments(argv: &[Word]) -> SentArguments {
    let (operands, method) = httpie_operands(argv);
    let mut sent = SentArguments {
        whole: httpie_request_items(argv)
            .into_iter()
            .filter(|(_, separator)| !separator.ends_with('@'))
            .map(|(index, _)| index as u32)
            .collect(),
        before: Vec::new(),
    };
    if let Some(&(index, _)) = operands.get(usize::from(method)) {
        sent.push_url(index as u32, &argv[index]);
    }
    sent.normalize();
    sent
}

/// A single HTTPS request whose one computed item is an authentication
/// header (`authentication_header_kind`), as curl's `authentication_header`
/// certifies `-H`: its argv position and scheme. Options that may print, redirect, proxy or store the
/// header (`--verbose`, `--print`, `--follow`, `--session`, `--proxy`, ...)
/// leave the use uncertified.
fn httpie_authentication_item(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
) -> Option<(u32, &'static str)> {
    let (operands, method) = httpie_operands(ctx.argv);
    let (url_index, url) = *operands.get(usize::from(method))?;
    if ctx.argv[url_index].as_literal().is_none() || !certifiable_https_url(url) {
        return None;
    }
    let items = httpie_request_items(ctx.argv);
    let item_indices = items
        .iter()
        .map(|(index, _)| *index)
        .collect::<BTreeSet<_>>();
    let method_index = method.then(|| operands[0].0);
    let mut authentication = None;
    for (index, word) in ctx.argv.iter().enumerate().skip(1) {
        if Some(index) == method_index || index == url_index {
            continue;
        }
        if !item_indices.contains(&index) {
            // Only options that change neither where the request goes nor
            // what is shown or kept of it.
            if !matches!(
                word.as_literal(),
                Some(
                    "--body"
                        | "-b"
                        | "--json"
                        | "-j"
                        | "--form"
                        | "-f"
                        | "--check-status"
                        | "--ignore-stdin"
                        | "-I"
                        | "--quiet"
                        | "-q"
                )
            ) {
                return None;
            }
            continue;
        }
        let computed = word
            .as_literal()
            .and_then(|text| host_environment_header(builder, ctx, index as u32, text));
        let header = computed.as_ref().unwrap_or(word);
        if header.as_literal().is_some() {
            continue;
        }
        if authentication
            .replace((index as u32, authentication_header_kind(header)?))
            .is_some()
        {
            return None;
        }
    }
    authentication
}
