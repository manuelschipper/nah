use effinterp_proto::ProvenanceRef;

use super::package_index::{record_package_index_download, uv_index_url};
use super::package_install::requested_package_attrs_from_operands;
use crate::builder::PlanBuilder;
use crate::models::common::arg_effect;
use crate::models::{CommandModel, InvocationCtx};
use crate::program_roles::package_manager::ecosystem;
use crate::value::unresolved_resource;
use crate::word::Word;

/// Adds literal package indexes and requested packages after the declarative
/// uv model runs. The package operands need a wholly literal install tail.
pub(in crate::models) fn with_uv_requested_packages(
    owner: Box<dyn CommandModel>,
) -> Box<dyn CommandModel> {
    Box::new(UvRequestedPackages { owner })
}

struct UvRequestedPackages {
    owner: Box<dyn CommandModel>,
}

impl CommandModel for UvRequestedPackages {
    fn id(&self) -> &'static str {
        self.owner.id()
    }

    fn command_names(&self) -> &'static [&'static str] {
        self.owner.command_names()
    }

    fn domains(&self) -> &'static [&'static str] {
        self.owner.domains()
    }

    fn declaration_digest(&self) -> Option<&str> {
        self.owner.declaration_digest()
    }

    fn matches_subcommand(&self, argv: &[Word], name: &str) -> bool {
        self.owner.matches_subcommand(argv, name)
    }

    fn records_process(&self) -> bool {
        self.owner.records_process()
    }

    fn may_print_environment(&self) -> bool {
        self.owner.may_print_environment()
    }

    fn requires_established_identity(&self, ctx: &InvocationCtx) -> bool {
        self.owner.requires_established_identity(ctx)
    }

    fn applies_under_unresolved_identity(&self, ctx: &InvocationCtx) -> bool {
        self.owner.applies_under_unresolved_identity(ctx)
    }

    fn stdout_value_bindings(&self, argv: &[Word]) -> Vec<crate::models::ModelCausalBinding> {
        self.owner.stdout_value_bindings(argv)
    }

    fn causal_bindings(&self, argv: &[Word]) -> Vec<crate::models::ModelCausalBinding> {
        self.owner.causal_bindings(argv)
    }

    fn descriptor_operands(&self, argv: &[Word]) -> Vec<(u32, Word)> {
        self.owner.descriptor_operands(argv)
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        self.owner.apply(builder, ctx, model_node);
        for (index, url) in uv_indexes(ctx.argv) {
            record_package_index_download(builder, ctx, model_node, index, url);
        }
        if let Some((index, operands)) = uv_requested_packages(ctx.argv)
            && let Some(ecosystem) = ecosystem("uv")
        {
            arg_effect(
                builder,
                ctx,
                model_node,
                index,
                "network.download",
                unresolved_resource("network"),
                requested_package_attrs_from_operands(ecosystem, operands),
            );
        }
    }
}

/// Value-taking options of uv 0.9's `pip install` and `add`; every other
/// option takes none.
const UV_INSTALL_VALUE_OPTIONS: &[&str] = &[
    "-C",
    "-P",
    "-b",
    "-c",
    "-e",
    "-f",
    "-i",
    "-m",
    "-p",
    "-r",
    "--bounds",
    "--branch",
    "--build-constraints",
    "--cache-dir",
    "--color",
    "--config-file",
    "--config-setting",
    "--constraint",
    "--constraints",
    "--default-index",
    "--directory",
    "--editable",
    "--exclude-newer",
    "--extra",
    "--extra-index-url",
    "--find-links",
    "--group",
    "--index",
    "--index-strategy",
    "--index-url",
    "--keyring-provider",
    "--link-mode",
    "--marker",
    "--no-binary",
    "--only-binary",
    "--optional",
    "--override",
    "--overrides",
    "--package",
    "--prefix",
    "--prerelease",
    "--project",
    "--python",
    "--python-platform",
    "--python-version",
    "--reinstall-package",
    "--resolution",
    "--rev",
    "--script",
    "--tag",
    "--target",
    "--torch-backend",
    "--upgrade-package",
];

/// The literal package operands of `uv pip install` and `uv add`, with the
/// argv index of the first.
fn uv_requested_packages(argv: &[Word]) -> Option<(u32, Vec<&str>)> {
    let start = uv_install_start(argv)?;
    let mut operands = Vec::new();
    let mut first = None;
    let mut index = start;
    let mut options_end = false;
    while index < argv.len() {
        let word = argv[index].as_literal()?;
        if !options_end && word == "--" {
            options_end = true;
        } else if !options_end && UV_INSTALL_VALUE_OPTIONS.contains(&word) {
            index += 1;
        } else if options_end || !word.starts_with('-') {
            first.get_or_insert(index);
            operands.push(word);
        }
        index += 1;
    }
    Some((u32::try_from(first?).ok()?, operands))
}

/// The argv index where the options and operands of `uv pip install` or
/// `uv add` start, after uv's global options (`uv --quiet pip install`).
fn uv_install_start(argv: &[Word]) -> Option<usize> {
    // uv 0.9's global options that take a value.
    const GLOBAL_VALUE_OPTIONS: &[&str] = &[
        "--allow-insecure-host",
        "--cache-dir",
        "--color",
        "--config-file",
        "--directory",
        "--project",
        "--python-preference",
    ];
    let mut index = 1;
    while let Some(word) = argv.get(index)?.as_literal() {
        if !word.starts_with('-') {
            break;
        }
        index += if GLOBAL_VALUE_OPTIONS.contains(&word) {
            2
        } else {
            1
        };
    }
    match (
        argv.get(index)?.as_literal()?,
        argv.get(index + 1).and_then(Word::as_literal),
    ) {
        ("pip", Some("install")) => Some(index + 2),
        ("add", _) => Some(index + 1),
        _ => None,
    }
}

/// The indexes a `uv pip install` or `uv add` asks for packages, each literal
/// URL with the index of the word that holds it: the default index (the last
/// `-i`, `--index-url` or `--default-index`) and every `--extra-index-url` and
/// `--index` (`NAME=URL` or a URL). None when `--offline`, `--no-index` or
/// help, anywhere before `--`, keeps uv off every index.
fn uv_indexes(argv: &[Word]) -> Vec<(usize, &str)> {
    let Some(start) = uv_install_start(argv) else {
        return Vec::new();
    };
    if argv[1..]
        .iter()
        .filter_map(Word::as_literal)
        .take_while(|word| *word != "--")
        .any(|word| matches!(word, "--offline" | "--no-index" | "-h" | "--help"))
    {
        return Vec::new();
    }
    let mut default = None;
    let mut extra = Vec::new();
    let mut index = start;
    while let Some(word) = argv.get(index) {
        let Some(word) = word.as_literal() else {
            index += 1;
            continue;
        };
        if word == "--" {
            break;
        }
        let (name, attached) = match word.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name, Some((index, value))),
            _ => match word.strip_prefix("-i").filter(|rest| !rest.is_empty()) {
                Some(value) => ("-i", Some((index, value))),
                None => (word, None),
            },
        };
        let takes_value = UV_INSTALL_VALUE_OPTIONS.contains(&name);
        let value = attached.or_else(|| {
            takes_value
                .then(|| Some((index + 1, argv.get(index + 1)?.as_literal()?)))
                .flatten()
        });
        if takes_value && attached.is_none() {
            index += 1;
        }
        match (name, value) {
            ("-i" | "--index-url" | "--default-index", Some(value)) => default = Some(value),
            ("--extra-index-url", Some(value)) => extra.push(value),
            ("--index", Some((at, value))) => extra.push((at, uv_index_url(value))),
            _ => {}
        }
        index += 1;
    }
    default.into_iter().chain(extra).collect()
}
