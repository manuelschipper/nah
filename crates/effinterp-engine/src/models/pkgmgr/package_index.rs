use effinterp_proto::{ProvenanceRef, ResourceExpr};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::arg_effect;
use crate::word::Word;

/// A download from the package index or registry that `url`, the literal
/// value of an install's option at argv `index`, names. A value that names no
/// host, such as a local path, adds nothing.
pub(super) fn record_package_index_download(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    index: usize,
    url: &str,
) {
    if let Some(identity) = crate::value::parse_url_endpoint(url) {
        arg_effect(
            builder,
            ctx,
            model_node,
            index as u32,
            "network.download",
            ResourceExpr::Concrete { identity },
            Default::default(),
        );
    }
}

/// Record package configuration using the runner's parsed options. Call
/// before emitting script effects so the runner's script binding still
/// selects the download of the script itself.
pub(in crate::models) fn record_runner_option_downloads<'a>(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    model: &str,
    options: impl DoubleEndedIterator<Item = (&'a str, usize, Option<&'a Word>)> + Clone,
) {
    let (default_names, dependencies): (&[_], &[_]) = match model {
        "p18b/package-build-vcs/uv@v1" | "p18b/package-build-vcs/uvx@v1" => (
            &["--default-index", "--index-url", "-i"],
            &[
                "--with-requirements",
                "--with",
                "-w",
                "--with-editable",
                "--from",
            ],
        ),
        "p18b/package-build-vcs/pipx@v1" => (&["--index-url", "-i"], &["--spec", "--with"]),
        "p18b/package-build-vcs/npx@v1" => (&["--registry"], &[]),
        "p18b/package-build-vcs/bunx@v1" => (&["--registry", "--reg", "--config.registry"], &[]),
        _ => return,
    };
    let has = |names: &[&str]| {
        options
            .clone()
            .any(|(option, _, _)| names.contains(&option))
    };
    if has(&["--offline", "--no-install"]) {
        return;
    }
    let sync = !has(&["--no-sync"]) || has(dependencies);
    let index_enabled = sync && !has(&["--no-index"]);
    let mut download = |index, url: &str| {
        if url.starts_with("https://") || url.starts_with("http://") {
            record_package_index_download(builder, ctx, model_node, index, url);
        }
    };
    if index_enabled
        && let Some((option, index, Some(value))) = options
            .clone()
            .rfind(|(option, _, _)| default_names.contains(option))
        && let Some(value) = value.as_literal()
    {
        download(
            index,
            if option == "--default-index" {
                uv_index_url(value)
            } else {
                value
            },
        );
    }
    let literal_values = options
        .clone()
        .filter_map(|(option, index, value)| Some((option, index, value?.as_literal()?)));
    for (option, index, value) in literal_values {
        match option {
            "--index" if index_enabled => download(index, uv_index_url(value)),
            "--extra-index-url" if index_enabled => download(index, value),
            "--find-links" | "-f" if sync => download(index, value),
            _ if dependencies.contains(&option) => {
                download(index, value.strip_prefix("git+").unwrap_or(value));
            }
            _ => {}
        }
    }
}

pub(super) fn uv_index_url(value: &str) -> &str {
    match value.split_once('=') {
        Some((name, url)) if !name.contains("://") => url,
        _ => value,
    }
}

/// The registry an npm, pnpm or Yarn install fetches from, as its literal
/// `--registry` value with the index of the word that holds it: the last one
/// before `--`, as each reads its configuration. None when the last
/// `--offline` setting keeps the install off the network.
pub(super) fn node_install_registry(argv: &[Word]) -> Option<(usize, &str)> {
    let mut registry = None;
    let mut offline = false;
    let mut index = 1;
    while let Some(word) = argv.get(index) {
        match word.as_literal() {
            Some("--") => break,
            Some("--registry") => {
                registry = argv
                    .get(index + 1)
                    .and_then(Word::as_literal)
                    .map(|value| (index + 1, value));
                index += 1;
            }
            Some("--offline" | "--offline=true") => offline = true,
            Some("--offline=false" | "--no-offline") => offline = false,
            Some(word) => {
                if let Some(value) = word.strip_prefix("--registry=") {
                    registry = Some((index, value));
                }
            }
            None => {}
        }
        index += 1;
    }
    registry.filter(|_| !offline)
}
