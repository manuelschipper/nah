use effinterp_proto::{ProvenanceRef, ResourceExpr, ResourceIdentity};

use super::package_index::record_package_index_download;
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::arg_effect;
use crate::word::Word;

/// pip install's long options that take a value, from pip 25.1's install
/// parser (its own options and pip's general options).
const PIP_INSTALL_VALUE_OPTIONS: &[&str] = &[
    "--abi",
    "--cache-dir",
    "--cert",
    "--client-cert",
    "--config-settings",
    "--constraint",
    "--default-timeout",
    "--editable",
    "--exists-action",
    "--extra-index-url",
    "--find-links",
    "--global-option",
    "--group",
    "--implementation",
    "--index-url",
    "--keyring-provider",
    "--local-log",
    "--log",
    "--log-file",
    "--no-binary",
    "--only-binary",
    "--platform",
    "--prefix",
    "--progress-bar",
    "--proxy",
    "--pypi-url",
    "--python",
    "--python-version",
    "--report",
    "--requirement",
    "--resume-retries",
    "--retries",
    "--root",
    "--root-user-action",
    "--source",
    "--source-dir",
    "--source-directory",
    "--src",
    "--target",
    "--timeout",
    "--trusted-host",
    "--upgrade-strategy",
    "--use-deprecated",
    "--use-feature",
];

/// pip install's long options that take no value. optparse accepts any
/// unique prefix of a long option, so a prefix is resolved against both lists.
const PIP_INSTALL_FLAG_OPTIONS: &[&str] = &[
    "--break-system-packages",
    "--check-build-dependencies",
    "--compile",
    "--debug",
    "--disable-pip-version-check",
    "--dry-run",
    "--force-reinstall",
    "--help",
    "--ignore-installed",
    "--ignore-requires-python",
    "--isolated",
    "--no-build-isolation",
    "--no-cache-dir",
    "--no-clean",
    "--no-color",
    "--no-compile",
    "--no-dependencies",
    "--no-deps",
    "--no-index",
    "--no-input",
    "--no-python-version-warning",
    "--no-use-pep517",
    "--no-user",
    "--no-warn-conflicts",
    "--no-warn-script-location",
    "--pre",
    "--prefer-binary",
    "--quiet",
    "--require-hashes",
    "--require-venv",
    "--require-virtualenv",
    "--upgrade",
    "--use-pep517",
    "--user",
    "--verbose",
    "--version",
];

/// pip install's short options that take a value; its other short options
/// (`-I`, `-U`, `-V`, `-h`, `-q`, `-v`) take none.
const PIP_INSTALL_SHORT_VALUE_OPTIONS: &str = "Ccefirt";

/// What a `pip install` names, each word with the argv index that spells it:
/// the requirements it installs and the package indexes it may ask for them.
#[derive(Default)]
pub(super) struct PipArguments<'a> {
    pub(super) requirements: Vec<(usize, &'a str)>,
    /// The last `-i`/`--index-url`, which replaces any earlier one.
    index_url: Option<(usize, &'a str)>,
    extra_index_urls: Vec<(usize, &'a str)>,
    /// `--no-index`, which leaves both kinds of index unused.
    no_index: bool,
}

impl<'a> PipArguments<'a> {
    /// The indexes pip asks for packages, none under `--no-index`.
    fn indexes(&self) -> Vec<(usize, &'a str)> {
        if self.no_index {
            return Vec::new();
        }
        self.index_url
            .into_iter()
            .chain(self.extra_index_urls.iter().copied())
            .collect()
    }
}

/// The requirements and indexes of a `pip install` whose subcommand is at
/// `sub_index`, or `None` when help, before or after the subcommand, ends pip
/// before it installs anything.
pub(super) fn pip_install_arguments<'a>(
    ctx: &'a InvocationCtx<'_>,
    sub_index: usize,
) -> Option<PipArguments<'a>> {
    // pip parses its global options up to the subcommand, then the install
    // options after it; either phase's help exits.
    pip_arguments(ctx, 1..sub_index)?;
    pip_arguments(ctx, sub_index + 1..ctx.argv.len())
}

/// The requirement operands and `-e`/`--editable` values among `range` of the
/// argv, and the `-i`/`--index-url`/`--extra-index-url` values, each with its
/// index, read the way pip's optparse parser assigns arguments to options;
/// `None` when the range asks for help. Other options' values, such as
/// `--target` or `-r`, are never requirements, and a value spelled `--help`
/// is not help.
fn pip_arguments<'a>(
    ctx: &'a InvocationCtx<'_>,
    range: std::ops::Range<usize>,
) -> Option<PipArguments<'a>> {
    let mut arguments = PipArguments::default();
    let requirements = &mut arguments.requirements;
    let mut words = ctx
        .argv
        .iter()
        .enumerate()
        .take(range.end)
        .skip(range.start);
    while let Some((index, word)) = words.next() {
        let Some(word) = word.as_literal() else {
            continue;
        };
        if word == "--" {
            requirements
                .extend(words.filter_map(|(index, word)| Some((index, word.as_literal()?))));
            break;
        }
        // A long option, or a unique prefix of one, with its value attached
        // after `=` or in the next argument.
        if let Some(long) = word.strip_prefix("--") {
            let (name, attached) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (long, None),
            };
            let name = format!("--{name}");
            let known = PIP_INSTALL_VALUE_OPTIONS
                .iter()
                .chain(PIP_INSTALL_FLAG_OPTIONS)
                .copied();
            let option = known.clone().find(|option| *option == name).or_else(|| {
                let mut matches = known.filter(|option| option.starts_with(&name));
                matches.next().filter(|_| matches.next().is_none())
            });
            if option == Some("--help") {
                return None;
            }
            if option == Some("--no-index") {
                arguments.no_index = true;
            }
            if option.is_some_and(|option| PIP_INSTALL_VALUE_OPTIONS.contains(&option)) {
                let value = match attached {
                    Some(value) => Some((index, value)),
                    None => words
                        .next()
                        .and_then(|(index, word)| Some((index, word.as_literal()?))),
                };
                match option {
                    Some("--editable") => requirements.extend(value),
                    Some("--index-url") => arguments.index_url = value.or(arguments.index_url),
                    Some("--extra-index-url") => arguments.extra_index_urls.extend(value),
                    _ => {}
                }
            }
            continue;
        }
        // A cluster of short options; a value-taking one takes the rest of the
        // word, or the next argument.
        if let Some(cluster) = word.strip_prefix('-').filter(|cluster| !cluster.is_empty()) {
            for (offset, short) in cluster.char_indices() {
                if short == 'h' {
                    return None;
                }
                if PIP_INSTALL_SHORT_VALUE_OPTIONS.contains(short) {
                    let rest = &cluster[offset + short.len_utf8()..];
                    let value = if rest.is_empty() {
                        words
                            .next()
                            .and_then(|(index, word)| Some((index, word.as_literal()?)))
                    } else {
                        Some((index, rest))
                    };
                    match short {
                        'e' => requirements.extend(value),
                        'i' => arguments.index_url = value.or(arguments.index_url),
                        _ => {}
                    }
                    break;
                }
            }
            continue;
        }
        requirements.push((index, word));
    }
    Some(arguments)
}

/// The repository a pip VCS requirement clones: a `git+http://`,
/// `git+https://` or `git+ssh://` URL, alone or as the direct reference of a
/// named requirement (`name @ git+…`, PEP 508). The endpoint is read from the
/// URL; its `@rev` and `#egg=` suffixes stay in the endpoint's path.
fn pip_vcs_endpoint(requirement: &str) -> Option<ResourceIdentity> {
    let url = match requirement.split_once('@') {
        Some((name, reference)) if !requirement.starts_with("git+") => {
            let name = name.trim();
            let name = name.split_once('[').map_or(name, |(name, _)| name);
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
            {
                return None;
            }
            // A marker follows the URL after whitespace.
            reference.split_whitespace().next()?
        }
        _ => requirement,
    };
    let url = url.strip_prefix("git+")?;
    ["http://", "https://", "ssh://"]
        .iter()
        .any(|scheme| url.to_ascii_lowercase().starts_with(scheme))
        .then(|| crate::value::parse_url_endpoint(url))
        .flatten()
}

/// State the indexes, VCS sources and local project inputs the install selects.
pub(super) fn pip_install_inputs(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    sub_index: usize,
) {
    let arguments = pip_install_arguments(ctx, sub_index).unwrap_or_default();
    for (index, url) in arguments.indexes() {
        record_package_index_download(builder, ctx, model_node, index, url);
    }
    for (index, requirement) in arguments.requirements {
        local_python_project_inputs(builder, ctx, model_node, index as u32, requirement);
        if let Some(identity) = pip_vcs_endpoint(requirement) {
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
}

/// A local Python requirement can select a project's backend or setup script.
/// Package names, remote requirements and built or source archives select no project directory.
pub(in crate::models) fn local_python_project_inputs(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    index: u32,
    requirement: &str,
) {
    if !(requirement.starts_with('.') || requirement.contains('/')) || requirement.contains(':') {
        return;
    }
    let name = requirement.rsplit('/').next().unwrap_or(requirement);
    if name.contains(".tar.")
        || [".whl", ".zip", ".tar", ".tgz", ".tbz"]
            .iter()
            .any(|suffix| name.ends_with(suffix))
    {
        return;
    }
    let directory = ctx.resolve_fs_word(&Word::literal(requirement));
    for file in ["pyproject.toml", "setup.py"] {
        crate::models::build::unread_project_input(
            builder,
            ctx,
            model_node,
            index,
            effinterp_proto::filesystem_path(file, Some(directory.clone()), ctx.nest.path_platform),
        );
    }
}
