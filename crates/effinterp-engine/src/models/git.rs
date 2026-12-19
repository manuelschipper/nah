//! git: subcommand dispatch with a small effect taxonomy mapped from nah's
//! guard families. Operations (domain "git"): read, index_write,
//! worktree_write, worktree_discard, ref_update, history_rewrite,
//! recovery_destroy, config_write, remote_sync.
//!
//! This file owns the invocation: the global options, alias expansion, the
//! `SubCtx` effect emitters and the `dispatch` table. Each subcommand's
//! effects live in the `git/git_*.rs` module `dispatch` calls, named for
//! the question it answers (`git_recovery`, `git_history_rewrite`,
//! `git_read`); the helpers they share are `git_repository` (which
//! repository is selected), `git_options` (option scanning), `git_pathspec`
//! (what a pathspec selects) and `git_config` (the configuration read).

use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain,
    Effect, ExecutionInputRole, ExecutionPhase, ExecutionSelector, Modality, Operation,
    ProvenanceKind, ProvenanceRef, ResourceExpr, ResourceIdentity,
};

use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, Scanned, scan_literal};
use crate::models::common::{
    Attrs, RuntimeSourceLanguage, arg_node, attrs, fs_arg_effect, fs_arg_node,
    program_output_attrs, runtime_searched_source,
};
use crate::models::net::parse_network_endpoint_operand;
use crate::models::{CommandModel, InvocationCtx, PrintedShape};
use crate::paths::{fs_word_uses_cwd, resolve_fs_word};
use crate::value::unresolved_resource;
use crate::word::Word;

mod git_apply;
mod git_bisect;
mod git_checkout;
mod git_clean;
mod git_config;
pub use git_config::git_config_settings;
mod git_config_command;
mod git_configured_programs;
mod git_content_selection;
mod git_fetch;
mod git_history_rewrite;
mod git_index;
mod git_listed_paths;
mod git_message;
mod git_object_read;
mod git_option_table;
pub use git_option_table::git_boundary_options;
mod git_options;
mod git_parser;
mod git_pathspec;
pub(super) mod git_push;
mod git_push_remote_source;
mod git_read;
mod git_recovery;
mod git_ref_update;
mod git_remote;
mod git_repository;
mod git_reset;
mod git_submodule;
mod git_worktree;

use git_checkout::{checkout, checkout_in_patch_mode, checkout_index};
use git_clean::clean;
use git_config::{
    Alias, ConfigEntry, GIT_ALIAS_DEPTH, command_parameters, config_env_setting,
    config_option_setting, config_value, config_values, entry_values, expand_includes,
    file_configs, git_bool, inherited_configs, repository_aliases, shell_alias_cwd, split_alias,
    supplied_config_preserves_discard,
};
use git_config_command::{printed_configuration, record_config_write};
use git_fetch::{clone_destination, clone_request, fetch_or_pull};
use git_history_rewrite::{GIT_FILTER_REPO, GitFilterRepo, history_rewrite};
use git_index::{git_add, git_mv, git_rm};
use git_object_read::{
    archive, cat_file, record_shown_object_reads, shown_objects, tree_or_ref_query,
};
use git_options::{
    git_controls_known, git_help_requested, git_options_known, parsed_effective_flag,
};
use git_pathspec::{insert_pathspec_options, is_worktree_root_pathspec};
use git_push::{PushArgs, push, send_pack};
use git_read::{
    PrintedFileContent, diff_format, diff_no_index, diff_no_index_files, grep_arguments,
    implicit_no_index, is_read_form, printed_file_content, read_form,
};
use git_recovery::{gc, maintenance, prune, reflog, repack, stash};
use git_ref_update::{branch_or_tag, update_ref, update_ref_stdin};
use git_remote::remote;
use git_repository::{
    effective_cwd, repo_expr, repo_uses_cwd, selects_by_discovery, worktree_resource,
};
use git_reset::{read_tree, reset};
use git_submodule::{submodule_add, submodule_deinit, submodule_foreach};
use git_worktree::worktree;

pub(super) fn git_models() -> Vec<Box<dyn CommandModel>> {
    vec![Box::new(Git), Box::new(GitFilterRepo)]
}

const ALL_DOMAINS: [&str; effinterp_proto::DOMAINS.len()] = effinterp_proto::DOMAINS;

struct Git;

fn global_options(argv: &[Word]) -> git_parser::GitScan<'_> {
    git_parser::parse("global", argv).expect("globals have an option table")
}

fn global_query(word: &str) -> bool {
    matches!(
        word,
        "-h" | "--help"
            | "-v"
            | "--version"
            | "--exec-path"
            | "--html-path"
            | "--man-path"
            | "--info-path"
    ) || word.strip_prefix("--list-cmds=").is_some_and(|list| {
        let list = list.strip_suffix(',').unwrap_or(list);
        list.is_empty()
            || list == "parseopt"
            || list.split(',').all(|name| {
                matches!(
                    name,
                    "builtins"
                        | "main"
                        | "others"
                        | "nohelpers"
                        | "alias"
                        | "config"
                        | "deprecated"
                ) || name
                    .strip_prefix("list-")
                    .is_some_and(|category| !category.is_empty())
            })
    })
}

fn git_argument_rejection(builder: &mut PlanBuilder, detail: &str) {
    if let Some(process) = (0..builder.effects_len()).rev().find(|&index| {
        builder.effect_execution(index) == Some(builder.current_execution())
            && builder.effect_operation(index) == Some("process.exec")
    }) {
        builder.extend_effect_evidence(
            process,
            [(
                "argument_rejection".into(),
                AttrValue::String(detail.into()),
            )],
        );
    }
}

fn request_attrs(pairs: &[(&str, bool)]) -> Attrs {
    pairs
        .iter()
        .map(|(key, value)| ((*key).to_string(), AttrValue::Bool(*value)))
        .collect()
}

fn string_list(values: &[impl AsRef<str>]) -> AttrValue {
    AttrValue::List(
        values
            .iter()
            .map(|value| AttrValue::String(value.as_ref().into()))
            .collect(),
    )
}

/// Global options collected before the subcommand.
struct GlobalPath {
    index: u32,
    word: Word,
}

#[derive(Default)]
struct Globals {
    /// The working directory selected by -C, chaining literal relative paths.
    repo_dir: Option<GlobalPath>,
    work_tree: Option<GlobalPath>,
    git_dir: Option<GlobalPath>,
    /// The configuration the invocation reads, in precedence order, lowest
    /// first: earlier `git config` writes in this subject by scope (system,
    /// global, local, worktree), then the environment's settings, then -c
    /// key=value pairs.
    configs: Vec<ConfigEntry>,
    /// The `GIT_CONFIG_PARAMETERS` value git hands the commands it runs when
    /// -c options add to it: `None` when there are none (the inherited value
    /// passes through), `Some(None)` when it is not statically known.
    command_parameters: Option<Option<String>>,
    /// -c alias.<name>=<expansion> pairs, with the argv position of the value.
    aliases: Vec<Alias>,
    /// A -c was not statically resolvable.
    opaque_config: bool,
    discard_options_widen: bool,
    /// A selector changes repository discovery or behavior in a way the state reader cannot reproduce.
    repository_location_unknown: bool,
    /// An override of the directory Git uses for external helper dispatch.
    exec_path_override: bool,
    namespace: Option<Word>,
    bare_dir: Option<ResourceExpr>,
    no_replace_objects: bool,
    /// `--literal-pathspecs`, `--no-literal-pathspecs`, `--glob-pathspecs`
    /// or `--noglob-pathspecs`, in argument order.
    pathspec_options: Vec<&'static str>,
}

/// git looks an alias up only for a name it has no command for, so an alias
/// never shadows one of these.
const GIT_SUBCOMMANDS: &[&str] = &[
    "add",
    "am",
    "annotate",
    "apply",
    "archive",
    "bisect",
    "blame",
    "branch",
    "bundle",
    "cat-file",
    "check-attr",
    "check-ignore",
    "check-mailmap",
    "check-ref-format",
    "checkout",
    "checkout-index",
    "cherry",
    "cherry-pick",
    "clean",
    "clone",
    "column",
    "commit",
    "commit-tree",
    "config",
    "count-objects",
    "credential",
    "describe",
    "diff",
    "diff-files",
    "diff-index",
    "diff-tree",
    "difftool",
    "fast-export",
    "fast-import",
    "fetch",
    "fetch-pack",
    "filter-branch",
    "fmt-merge-msg",
    "for-each-ref",
    "for-each-repo",
    "format-patch",
    "fsck",
    "gc",
    "grep",
    "hash-object",
    "help",
    "hook",
    "index-pack",
    "init",
    "interpret-trailers",
    "log",
    "ls-files",
    "ls-remote",
    "ls-tree",
    "mailinfo",
    "mailsplit",
    "maintenance",
    "merge",
    "merge-base",
    "merge-file",
    "merge-index",
    "merge-tree",
    "mergetool",
    "mktag",
    "mktree",
    "multi-pack-index",
    "mv",
    "name-rev",
    "notes",
    "pack-objects",
    "pack-refs",
    "patch-id",
    "prune",
    "prune-packed",
    "pull",
    "push",
    "range-diff",
    "read-tree",
    "rebase",
    "reflog",
    "remote",
    "repack",
    "replace",
    "request-pull",
    "rerere",
    "reset",
    "restore",
    "rev-list",
    "rev-parse",
    "revert",
    "rm",
    "send-pack",
    "shortlog",
    "show",
    "show-branch",
    "show-index",
    "show-ref",
    "sparse-checkout",
    "stage",
    "stash",
    "status",
    "stripspace",
    "submodule",
    "switch",
    "symbolic-ref",
    "tag",
    "unpack-file",
    "unpack-objects",
    "update-index",
    "update-ref",
    "update-server-info",
    "upload-archive",
    "upload-pack",
    "var",
    "verify-commit",
    "verify-pack",
    "verify-tag",
    "whatchanged",
    "worktree",
    "write-tree",
];

/// Whether `git rev-parse` with these arguments prints only an object name:
/// `--short` and `--verify` print one revision's object name after every
/// argument is read, and nothing when there is not exactly one, except for
/// a range or parent shorthand, which rev-parse prints as it reads it. Each option
/// must come before the first revision, since until `--verify` is on
/// rev-parse prints back an argument that names a file instead.
fn rev_parse_prints_object_name(args: &[Word]) -> bool {
    let Some(args) = args
        .iter()
        .map(Word::as_literal)
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    let short = |option: &str| {
        option.strip_prefix("--short").is_some_and(|length| {
            length.is_empty()
                || length
                    .strip_prefix('=')
                    .is_some_and(|length| length.parse::<u8>().is_ok())
        })
    };
    let first_revision = args
        .iter()
        .position(|arg| !arg.starts_with('-'))
        .unwrap_or(args.len());
    let (options, revisions) = args.split_at(first_revision);
    options
        .iter()
        .any(|option| *option == "--verify" || short(option))
        && options
            .iter()
            .all(|option| matches!(*option, "--verify" | "-q" | "--quiet") || short(option))
        && revisions.iter().all(|revision| {
            // Ranges (`A..B`, `A...B`) and parent shorthands (`R^@`, `R^!`,
            // `R^-`) print several lines before the count is checked.
            !revision.starts_with('-')
                && !revision.contains("..")
                && !revision.contains("^@")
                && !revision.contains("^!")
                && !revision.contains("^-")
        })
}

impl CommandModel for Git {
    fn domains(&self) -> &'static [&'static str] {
        &["environment", "filesystem", "git", "network", "process"]
    }

    fn id(&self) -> &'static str {
        "git/git@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["git"]
    }

    /// Content-printing Git reads pass working or recorded file content
    /// to stdout, so a redirection or pipe receives the historical content,
    /// the way `cat` hands its file on. An alias never shadows these names.
    fn causal_bindings(&self, argv: &[Word]) -> Vec<crate::models::ModelCausalBinding> {
        let scanned = global_options(argv).args;
        let sub = scanned.operands.iter().find(|(_, word)| {
            word.as_literal()
                .is_some_and(|value| !value.starts_with('-'))
        });
        // A patch, search or annotated file can print working files,
        // recorded paths, or both. Carry each source the model establishes.
        if let Some((index, word)) = sub
            && let Some(sub @ ("diff" | "blame" | "grep" | "log")) = word.as_literal()
        {
            let rest = &argv[*index as usize + 1..];
            if printed_file_content(sub, rest) != PrintedFileContent::Lines
                || sub == "diff" && diff_format(rest, None).1.is_some()
                || sub == "grep" && grep_arguments(rest).summary
            {
                return Vec::new();
            }
            return ["filesystem.read", "git.read"]
                .into_iter()
                .map(|operation| crate::models::ModelCausalBinding {
                    assurance: effinterp_proto::CausalAssurance::Conservative,
                    from: crate::models::ModelBindingEnd::Effect {
                        operation: operation.into(),
                        selection: effinterp_model_schema::EffectSelection::All,
                    },
                    to: crate::models::ModelBindingEnd::Port(effinterp_proto::Port::Stdout),
                })
                .collect();
        }
        // `git config` and `git remote` print values of the configuration
        // file they read.
        if sub
            .and_then(|(_, word)| word.as_literal())
            .is_some_and(|sub| matches!(sub, "config" | "remote"))
        {
            return vec![crate::models::ModelCausalBinding {
                assurance: effinterp_proto::CausalAssurance::Conservative,
                from: crate::models::ModelBindingEnd::Effect {
                    operation: "filesystem.read".into(),
                    selection: effinterp_model_schema::EffectSelection::All,
                },
                to: crate::models::ModelBindingEnd::Port(effinterp_proto::Port::Stdout),
            }];
        }
        let prints_objects = sub
            .and_then(|(_, word)| word.as_literal())
            .is_some_and(|sub| matches!(sub, "show" | "cat-file"));
        if !prints_objects {
            return Vec::new();
        }
        vec![crate::models::ModelCausalBinding {
            assurance: effinterp_proto::CausalAssurance::Conservative,
            from: crate::models::ModelBindingEnd::Effect {
                operation: "git.read".into(),
                selection: effinterp_model_schema::EffectSelection::All,
            },
            to: crate::models::ModelBindingEnd::Port(effinterp_proto::Port::Stdout),
        }]
    }

    /// `git rev-parse --short REV`, or `--verify`, prints one object name in
    /// hex, or nothing outside a repository or when REV names no object.
    /// A branch name (`--abbrev-ref`) may hold `/`, so it is no segment.
    fn printed_shape(&self, argv: &[Word]) -> Option<PrintedShape> {
        let scanned = global_options(argv);
        let (sub, _) = scanned.args.operands.iter().find(|(_, word)| {
            word.as_literal()
                .is_some_and(|value| !value.starts_with('-'))
        })?;
        let globals = argv[1..*sub as usize]
            .iter()
            .map(Word::as_literal)
            .collect::<Option<Vec<_>>>()?;
        (argv[*sub as usize].as_literal() == Some("rev-parse")
            && !scanned.help
            && !scanned.rejected.iter().any(|index| index < sub)
            && !scanned
                .args
                .unknown_flags
                .iter()
                .any(|(index, _)| index < sub)
            && !globals.into_iter().any(global_query)
            && rev_parse_prints_object_name(&argv[*sub as usize + 1..]))
        .then_some(PrintedShape::SegmentOrNothing)
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let scanned = global_options(ctx.argv);
        let subcommand = scanned.args.operands.iter().find_map(|(index, word)| {
            word.as_literal()
                .filter(|value| !value.starts_with('-'))
                .map(|value| (*index, value.to_string()))
        });
        let end = subcommand
            .as_ref()
            .map_or(ctx.argv.len(), |(index, _)| *index as usize);
        let Some(mut globals) = invocation_globals(builder, ctx, model_node, &scanned, end, false)
        else {
            return;
        };
        builder.declare_coverage(Domain::new("git"), CoverageLevel::Full);
        builder.declare_coverage(Domain::new("filesystem"), CoverageLevel::Full);
        builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);

        let Some((mut sub_index, mut sub)) = subcommand else {
            return; // bare `git` prints help
        };

        // `git -c alias.<name>=<command>` renames a subcommand for this one
        // invocation. The expansion is a git command line unless it starts
        // with `!`, which hands it to the shell instead.
        let mut alias_argv: Option<Vec<Word>> = None;
        let mut alias_provenance: Option<Vec<Vec<ProvenanceRef>>> = None;
        let mut observed_aliases = None;
        for depth in 0.. {
            let known_subcommand = GIT_SUBCOMMANDS.contains(&sub.as_str());
            let argv = alias_argv.as_deref().unwrap_or(ctx.argv);
            let rest = &argv[sub_index as usize + 1..];
            if git_options::immediate_help(&sub, rest, known_subcommand, depth == 0) {
                return;
            }
            if known_subcommand {
                break;
            }
            if globals.exec_path_override {
                // An external dashed command takes precedence over an alias.
                unresolved_alias_boundary(
                    builder,
                    model_node,
                    "Git's selected external command is not observed",
                );
            }
            let expanded_ctx;
            let current = if let Some(argv) = &alias_argv {
                expanded_ctx = alias_context(ctx, argv, alias_provenance.as_deref());
                &expanded_ctx
            } else {
                ctx
            };
            let inline = globals
                .aliases
                .iter()
                .rev()
                .find(|alias| alias.name.eq_ignore_ascii_case(&sub));
            if inline.is_none() && observed_aliases.is_none() {
                match repository_aliases(builder, current, &globals, model_node, sub_index) {
                    Ok(Some(aliases)) => observed_aliases = Some(aliases),
                    Ok(None) => break,
                    Err(detail) => {
                        // An installed git-filter-repo runs whatever alias
                        // the unread config defines (see below).
                        if sub == GIT_FILTER_REPO {
                            dispatch_invocation(
                                builder,
                                current,
                                &globals,
                                model_node,
                                sub_index,
                                &sub,
                                alias_argv.is_some(),
                            );
                        }
                        unresolved_alias_boundary(builder, model_node, detail);
                        return;
                    }
                }
            }
            let Some(alias) = inline.or_else(|| {
                observed_aliases
                    .as_ref()?
                    .iter()
                    .rev()
                    .find(|alias| alias.name.eq_ignore_ascii_case(&sub))
            }) else {
                break;
            };
            // git runs an installed `git-<name>` before it looks up an alias
            // of that name, and whether `git-filter-repo` is installed is not
            // observed: plan both the tool and the alias.
            if sub == GIT_FILTER_REPO {
                dispatch_invocation(
                    builder,
                    current,
                    &globals,
                    model_node,
                    sub_index,
                    &sub,
                    alias_argv.is_some(),
                );
                unresolved_alias_boundary(
                    builder,
                    model_node,
                    "git runs an installed git-filter-repo instead of this alias, and whether it is installed is not observed",
                );
            }
            let alias_node = alias
                .source_node
                .unwrap_or_else(|| arg_node(builder, current, alias.value_index.unwrap()));
            if depth == GIT_ALIAS_DEPTH {
                unresolved_alias_boundary(builder, model_node, "alias chain is too deep");
                return;
            }
            if let Some(source) = alias.expansion.strip_prefix('!') {
                let base = alias_argv.as_deref().unwrap_or(ctx.argv);
                let command_node = alias_provenance.as_ref().map_or_else(
                    || ctx.arg_antecedents(sub_index),
                    |provenance| provenance[sub_index as usize].clone(),
                );
                let command_node =
                    builder.node(ProvenanceKind::Argument { index: sub_index }, &command_node);
                // Git runs a shell alias through its compiled-in SHELL_PATH
                // (`/bin/sh` by default), not an `sh` found on PATH; an alias
                // without shell syntax is exec'd directly and searched on PATH.
                let forwarded = &base[sub_index as usize + 1..];
                let argv = git_run_command_argv(source, forwarded.to_vec());
                let mut provenance =
                    vec![vec![model_node, alias_node, command_node]; argv.len() - forwarded.len()];
                for index in sub_index as usize + 1..base.len() {
                    provenance.push(
                        alias_provenance
                            .as_ref()
                            .map(|provenance| provenance[index].clone())
                            .unwrap_or_else(|| vec![arg_node(builder, ctx, index as u32)]),
                    );
                }
                for name in ["GIT_DIR", "GIT_WORK_TREE"] {
                    crate::models::common::arg_effect(
                        builder,
                        ctx,
                        model_node,
                        0,
                        "environment.read",
                        ResourceExpr::Concrete {
                            identity: ResourceIdentity::EnvironmentVariable { name: name.into() },
                        },
                        Default::default(),
                    );
                }
                let toplevel = shell_alias_cwd(builder, current, &globals, sub_index);
                let cwd = toplevel
                    .as_deref()
                    .map(crate::value::fs_path_resource)
                    .unwrap_or(ResourceExpr::Parameter {
                        name: "git_toplevel".into(),
                    });
                ctx.nest.nest(
                    builder,
                    crate::nest::Transition::exec(
                        argv.iter().map(crate::nest::word_resource).collect(),
                        argv,
                    )
                    .cwd(cwd, None)
                    .runtime_cwd(toplevel.as_deref())
                    // The alias's commands receive the `-c` settings in
                    // GIT_CONFIG_PARAMETERS, as every command Git runs does.
                    .environment(
                        git_configured_programs::command_parameters_environment(&globals)
                            .into_iter()
                            .chain([("GIT_PREFIX".to_string(), None)])
                            .collect(),
                        Default::default(),
                        Default::default(),
                    )
                    .stdin(ctx.stdin)
                    .argv_provenance(Some(&provenance)),
                    &[model_node, alias_node, command_node],
                    ctx.depth,
                );
                return;
            }
            let (words, rejected) = split_alias(&alias.expansion);
            if rejected {
                git_argument_rejection(builder, "Git rejects an incomplete alias argument");
                unresolved_alias_boundary(
                    builder,
                    model_node,
                    "alias has an unclosed quote or ends with a backslash",
                );
            }
            let words = words.iter().map(Word::literal).collect::<Vec<_>>();
            let mut option_count = 0;
            let mut alias_rejects_options = false;
            if words
                .first()
                .and_then(Word::as_literal)
                .is_some_and(|word| word.starts_with('-'))
            {
                // Scan only the alias string here. Forwarded arguments can't
                // supply the missing command or an option value in an alias.
                let argv = std::iter::once(ctx.argv[0].clone())
                    .chain(words.iter().cloned())
                    .collect::<Vec<_>>();
                let options = global_options(&argv).args;
                let head = options
                    .operands
                    .iter()
                    .find(|(_, word)| word.as_literal().is_some_and(|word| !word.starts_with('-')))
                    .map_or(argv.len(), |(index, _)| *index as usize);
                option_count = head - 1;
                alias_rejects_options = options
                    .unknown_flags
                    .iter()
                    .any(|(index, _)| (*index as usize) < head);
                for flag in options
                    .flags
                    .iter()
                    .filter(|flag| (flag.index as usize) < head)
                {
                    if argv[flag.index as usize]
                        .as_literal()
                        .is_some_and(global_query)
                    {
                        return;
                    }
                    match flag.name {
                        "-c" | "--config-env" | "-p" | "--paginate" => {}
                        "-C" if flag.value.as_ref().and_then(Word::as_literal) == Some("") => {}
                        "-C"
                        | "--git-dir"
                        | "--work-tree"
                        | "-P"
                        | "--no-pager"
                        | "--literal-pathspecs"
                        | "--no-literal-pathspecs"
                        | "--glob-pathspecs"
                        | "--noglob-pathspecs"
                        | "--icase-pathspecs" => {
                            alias_rejects_options = true;
                        }
                        _ => {
                            alias_rejects_options |= flag.name != "--exec-path";
                            unresolved_alias_boundary(
                                builder,
                                model_node,
                                "an alias global option's effects are unmodeled",
                            );
                        }
                    }
                }
            }
            let Some(head_word) = words.get(option_count).and_then(Word::as_literal) else {
                return;
            };
            sub = head_word.to_string();
            let base = alias_argv.take().unwrap_or_else(|| ctx.argv.to_vec());
            let head = sub_index as usize;
            let mut expanded = base[..head].to_vec();
            expanded.extend(words.iter().cloned());
            expanded.extend_from_slice(&base[head + 1..]);
            alias_provenance = alias_provenance
                .take()
                .or_else(|| {
                    Some(
                        (0..base.len())
                            .map(|index| vec![arg_node(builder, ctx, index as u32)])
                            .collect(),
                    )
                })
                .filter(|provenance| provenance.len() == base.len())
                .map(|provenance| {
                    let mut derived = provenance[head].clone();
                    derived.push(alias_node);
                    let mut next = provenance[..head].to_vec();
                    next.extend(words.iter().map(|_| derived.clone()));
                    next.extend_from_slice(&provenance[head + 1..]);
                    next
                });
            if option_count != 0 {
                sub_index += option_count as u32;
                let expanded_ctx = alias_context(ctx, &expanded, alias_provenance.as_deref());
                let options = global_options(&expanded[..sub_index as usize]);
                let Some(selected) = invocation_globals(
                    builder,
                    &expanded_ctx,
                    model_node,
                    &options,
                    sub_index as usize,
                    true,
                ) else {
                    return;
                };
                globals = selected;
                observed_aliases = None;
                if alias_rejects_options {
                    git_argument_rejection(builder, "Git rejects a global argument in an alias");
                }
            }
            alias_argv = Some(expanded);
        }

        let expanded_ctx;
        let ctx = if let Some(argv) = &alias_argv {
            expanded_ctx = alias_context(ctx, argv, alias_provenance.as_deref());
            &expanded_ctx
        } else {
            ctx
        };
        dispatch_invocation(
            builder,
            ctx,
            &globals,
            model_node,
            sub_index,
            &sub,
            alias_argv.is_some(),
        );
    }
}

/// Read the same global options for the initial argv and for a recovered alias.
fn invocation_globals(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    parsed: &git_parser::GitScan<'_>,
    end: usize,
    expanded_alias: bool,
) -> Option<Globals> {
    let scanned = &parsed.args;
    let mut globals = Globals {
        repository_location_unknown: builder.environment_names_unknown()
            || ctx.nest.injected_environment_node().is_some()
            || effinterp_proto::GIT_UNOBSERVED_REPOSITORY_ENVIRONMENT
                .iter()
                .any(|name| ctx.environment_value(name).is_some()),
        no_replace_objects: ctx.environment_value("GIT_NO_REPLACE_OBJECTS").is_some(),
        exec_path_override: ctx.environment_value("GIT_EXEC_PATH").is_some(),
        ..Default::default()
    };
    // The -c pairs, in order, for the configuration git hands the
    // commands it runs.
    let mut command_pairs: Vec<(String, Option<String>)> = Vec::new();
    let mut rejected = false;
    let reject_option = |builder: &mut PlanBuilder, index, word: &str| {
        if ctx.argv[index as usize].as_literal().is_some() {
            // A rejected word in the wrapper does not introduce an unknown
            // Git operation. Record its position for the reading without it.
            builder.argument_rejection(model_node, &format!("Git rejects global {word}"));
            if !expanded_alias {
                builder.reject_argument(model_node, index);
            }
        } else {
            git_option_boundary(builder, model_node, "global", word);
        }
    };
    let mut global_errors = scanned.unknown_flags.iter().peekable();
    for flag in scanned
        .flags
        .iter()
        .filter(|flag| (flag.index as usize) < end)
    {
        while let Some((index, word)) = global_errors.next_if(|(index, _)| *index < flag.index) {
            reject_option(builder, *index, word);
            rejected = true;
        }
        let literal = ctx.argv[flag.index as usize].as_literal();
        if !rejected && literal.is_some_and(global_query) {
            return None;
        }
        if flag.name == "--list-cmds" {
            rejected = true;
            git_option_boundary(builder, model_node, "global", flag.name);
            continue;
        }
        if matches!(flag.name, "--work-tree" | "--git-dir")
            && flag.value.as_ref().and_then(Word::as_literal) == Some("")
        {
            rejected = true;
            globals.repository_location_unknown = true;
            continue;
        }
        globals.no_replace_objects |= flag.name == "--no-replace-objects";
        // An exec-path override changes helper dispatch, not the selected repository.
        // Its coverage depends on the eventual subcommand (including aliases).
        if flag.name == "--exec-path" {
            globals.exec_path_override = true;
            continue;
        }
        if flag.name == "--bare" {
            if globals.bare_dir.is_none() {
                globals.bare_dir = Some(git_repository::worktree_base(&globals, ctx));
            }
            continue;
        }
        globals.discard_options_widen |= parsed.discard_widening.contains(&flag.index);
        globals.repository_location_unknown |= flag.name == "--attr-source";
        if parsed.boundaries.contains(&(flag.index, flag.name)) {
            git_option_boundary(builder, model_node, "global", flag.name);
        }
        let Some(value) = &flag.value else {
            continue;
        };
        let path = GlobalPath {
            index: flag.value_index.unwrap(),
            word: value.clone(),
        };
        let setting = match flag.name {
            "-C" => {
                if value.as_literal() == Some("") {
                    continue;
                }
                let mut path = path;
                if let Some(previous) = &globals.repo_dir
                    && fs_word_uses_cwd(value, ctx.nest.path_platform)
                {
                    path.word = match (previous.word.as_literal(), value.as_literal()) {
                        (Some(base), Some(dir)) => Word::literal(crate::paths::join_cwd(base, dir)),
                        _ => Word::new(vec![crate::word::WordPart::Unknown]),
                    };
                }
                globals.repo_dir = Some(path);
                continue;
            }
            "--work-tree" => {
                globals.work_tree = Some(path);
                continue;
            }
            "--git-dir" => {
                globals.git_dir = Some(path);
                continue;
            }
            "--namespace" => {
                globals.namespace = Some(value.clone());
                continue;
            }
            "-c" => config_option_setting(value),
            "--config-env" => config_env_setting(ctx, value),
            _ => continue,
        };
        let Some((key, value)) = setting else {
            if value.as_literal().is_some() {
                rejected = true;
                git_option_boundary(builder, model_node, "global", flag.name);
            } else {
                globals.opaque_config = true;
            }
            continue;
        };
        if !key.contains('.') || key.starts_with('.') || key.ends_with('.') {
            rejected = true;
            continue;
        }
        // Config section names are case-insensitive; only a name in the
        // `alias` section can rename a subcommand.
        if let Some(name) = key
            .get(..6)
            .filter(|section| section.eq_ignore_ascii_case("alias."))
            .and_then(|_| key.get(6..))
        {
            let Some(expansion) = &value else {
                globals.opaque_config = true;
                continue;
            };
            globals.aliases.push(Alias {
                name: name.to_string(),
                expansion: expansion.clone(),
                value_index: Some(path.index),
                source_node: None,
            });
        }
        globals.configs.push(ConfigEntry {
            key: key.clone(),
            value: value.clone(),
            replaces: true,
            unobserved: false,
        });
        command_pairs.push((key, value));
    }
    for (index, word) in global_errors.filter(|(index, _)| (*index as usize) < end) {
        reject_option(builder, *index, word);
        rejected = true;
    }
    // Bare mode with a named worktree still selects an observable tree.
    // Without one, our worktree-based state reader cannot answer.
    if globals.bare_dir.is_some()
        && globals.work_tree.is_none()
        && ctx.environment_value("GIT_WORK_TREE").is_none()
    {
        globals.repository_location_unknown = true;
        globals.discard_options_widen = true;
        git_option_boundary(builder, model_node, "global", "--bare");
    }
    globals.opaque_config |= scanned.operands.iter().any(|(index, word)| {
        (*index as usize) < end && (word.as_literal().is_none() || word.as_literal() == Some("-"))
    });
    let discovered = selects_by_discovery(builder, ctx, &globals);
    let mut configs = inherited_configs(builder, ctx, &repo_expr(&globals, ctx), discovered);
    configs.append(&mut globals.configs);
    globals.configs = expand_includes(builder, ctx, model_node, configs, None, 0);
    globals.command_parameters = command_parameters(ctx, &command_pairs);
    globals.pathspec_options = scanned
        .flags
        .iter()
        .filter(|flag| (flag.index as usize) < end)
        .filter_map(|flag| match ctx.argv[flag.index as usize].as_literal()? {
            "--literal-pathspecs" => Some("--literal-pathspecs"),
            "--no-literal-pathspecs" => Some("--no-literal-pathspecs"),
            "--glob-pathspecs" => Some("--glob-pathspecs"),
            "--noglob-pathspecs" => Some("--noglob-pathspecs"),
            "--icase-pathspecs" => Some("--icase-pathspecs"),
            _ => None,
        })
        .collect();
    // Git's global options have no `--` separator. Preserve the
    // identifiable subcommand when the prefix would produce a usage error.
    if rejected {
        git_argument_rejection(builder, "Git rejects a global argument");
    }

    if globals.opaque_config {
        // Unknown config can affect the apparent command. Its known
        // reading still contributes effects.
        unresolved_alias_boundary(
            builder,
            model_node,
            "a global option that can define an alias was not statically resolvable",
        );
    }
    Some(globals)
}

/// Whether git runs the command `source` through the shell: git's
/// run-command hands a command with any shell syntax character to
/// `/bin/sh -c` and execs any other directly (run-command.c
/// `prepare_shell_cmd`). Aliases, `submodule foreach` and `rebase --exec`
/// all run their command this way.
fn git_runs_through_shell(source: &str) -> bool {
    source.contains([
        '|', '&', ';', '<', '>', '(', ')', '$', '`', '\\', '"', '\'', ' ', '\t', '\n', '*', '?',
        '[', '#', '~', '=', '%',
    ])
}

/// The argv git's run-command starts for the command `source` with `args`
/// under `use_shell` (run-command.c `prepare_shell_cmd`): `/bin/sh -c`
/// with `source` as `$0`, adding `"$@"` only when there are arguments, when
/// [`git_runs_through_shell`]; otherwise `source` itself as the program.
fn git_run_command_argv(source: &str, args: Vec<Word>) -> Vec<Word> {
    let mut argv = if git_runs_through_shell(source) {
        vec![
            Word::literal("/bin/sh"),
            Word::literal("-c"),
            Word::literal(if args.is_empty() {
                source.to_string()
            } else {
                format!("{source} \"$@\"")
            }),
            Word::literal(source),
        ]
    } else {
        vec![Word::literal(source)]
    };
    argv.extend(args);
    argv
}

fn alias_context<'a>(
    ctx: &'a InvocationCtx<'a>,
    argv: &'a [Word],
    provenance: Option<&'a [Vec<ProvenanceRef>]>,
) -> InvocationCtx<'a> {
    InvocationCtx {
        argv,
        argv_provenance: provenance,
        stdin: ctx.stdin,
        cwd: ctx.cwd,
        cwd_resource: ctx.cwd_resource.clone(),
        runtime_cwd: ctx.runtime_cwd,
        scope: ctx.scope,
        cwd_node: ctx.cwd_node,
        nest: ctx.nest,
        depth: ctx.depth,
        model_stack: ctx.model_stack.clone(),
    }
}

/// Only exempt builtins whose modeled operations do not dispatch child Git
/// processes. In-process checkout, status, worktree and commit operations
/// can still run Git for submodules, maintenance or other repository work.
/// Hooks and filters retain their independent coverage.
fn git_exec_path_selects_helpers(sub: &str) -> bool {
    !matches!(
        sub,
        "cat-file" | "clean" | "config" | "ls-files" | "tag" | "update-ref"
    )
}

fn dispatch_invocation(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    globals: &Globals,
    model_node: ProvenanceRef,
    sub_index: u32,
    sub: &str,
    expanded_alias: bool,
) {
    let rest_offset = sub_index + 1;
    let rest = &ctx.argv[rest_offset as usize..];

    let cwd = effective_cwd(globals, ctx);
    let unmodeled_option = std::cell::Cell::new(false);
    let sub_ctx = SubCtx {
        command: sub,
        globals,
        ctx,
        model_node,
        repo: repo_expr(globals, ctx),
        cwd,
        rest,
        rest_offset,
        sub_index,
        unmodeled_option: &unmodeled_option,
    };
    if globals.exec_path_override && (expanded_alias || git_exec_path_selects_helpers(sub)) {
        unmodeled_subcommand_boundary(
            builder,
            &sub_ctx,
            "Git's selected external helpers are not observed",
        );
    }
    let parsed = git_parser::parse(sub, &ctx.argv[sub_index as usize..]);
    if let Some(parsed) = &parsed {
        if !parsed.rejected.is_empty() || !parsed.invalid_values.is_empty() {
            git_argument_rejection(builder, "Git rejects a subcommand argument");
        }
        for index in &parsed.rejected {
            let partial_cluster = parsed.args.flags.iter().any(|flag| flag.index == *index);
            let index = sub_index + index;
            let word = &ctx.argv[index as usize];
            git_argument_boundary(
                builder,
                &sub_ctx,
                &format!("git {sub} rejects {}", word.render_raw()),
            );
            // Shell and wrapper provenance still index this argv. An alias
            // can insert its own arguments, so its indexes are different.
            if !partial_cluster && !expanded_alias {
                builder.reject_argument(model_node, index);
            }
        }
        if parsed.help {
            return;
        }
        for (_, name) in &parsed.boundaries {
            let mut boundary = git_option_gap(model_node, sub, name);
            if sub == "fetch" && git_fetch::fetch_worktree_option(name) {
                boundary.affected_resource = Some(sub_ctx.repo.clone());
            }
            builder.boundary(boundary);
        }
    }
    let first_effect = builder.effects_len();
    dispatch(builder, sub, &sub_ctx);
    git_configured_programs::configured_programs(builder, sub, &sub_ctx);
    if unmodeled_option.get() {
        git_argument_rejection(
            builder,
            "a Git subcommand option is not recognized by the model",
        );
    }
    // git locates the repository from its own environment before it reads
    // argv: `GIT_DIR` and `GIT_WORK_TREE` override discovery from the
    // working directory. A discard acts on whichever tree that resolution
    // picked, so the model declares the reads; without the declaration an
    // inherited value stays invisible and the working directory stands in
    // for a tree it does not name.
    if (first_effect..builder.effects_len())
        .any(|index| matches!(builder.effect_operation(index), Some("git.clean_request")))
    {
        for name in ["GIT_WORK_TREE", "GIT_DIR"] {
            crate::models::common::environment_input(builder, ctx, model_node, name);
        }
    }
}

struct SubCtx<'a> {
    command: &'a str,
    globals: &'a Globals,
    ctx: &'a InvocationCtx<'a>,
    model_node: ProvenanceRef,
    repo: ResourceExpr,
    cwd: Option<String>,
    rest: &'a [Word],
    rest_offset: u32,
    sub_index: u32,
    unmodeled_option: &'a std::cell::Cell<bool>,
}

impl SubCtx<'_> {
    fn parsed(&self) -> Option<git_parser::GitScan<'_>> {
        let argv = &self.ctx.argv[self.rest_offset as usize - 1..];
        git_parser::parse(self.command, argv)
    }

    /// Whether Git's parse established the controls. Catalogued boundaries
    /// describe missing effects independently of the understood arguments.
    fn discard_controls_known(&self) -> bool {
        self.parsed().is_none_or(|parsed| {
            let args = parsed.effect_arguments();
            git_controls_known(&args)
                && !parsed_effective_flag(&args, &["-p", "--patch"], &["--no-patch"])
        })
    }

    fn scanned<'a>(&'a self, names: &'a [&'a str]) -> Scanned<'a> {
        if let Some(mut parsed) = self.parsed() {
            parsed.args.flags.retain(|flag| names.contains(&flag.name));
            return parsed.args;
        }
        crate::models::args::scan_flag_occurrences(
            &self.ctx.argv[self.rest_offset as usize - 1..],
            &FlagSpec {
                value_flags: &[],
                known_flags: names,
                allow_abbreviation: true,
            },
        )
    }

    fn attached_value(&self, names: &[&str]) -> Option<String> {
        let parsed = self.parsed()?.args;
        let last = parsed
            .flags
            .iter()
            .rfind(|flag| names.contains(&flag.name))?;
        (last.value_index == Some(last.index))
            .then_some(last.value.as_ref()?.as_literal()?)
            .map(str::to_owned)
    }

    /// Non-flag words after the subcommand; `after_double_dash` restricts to
    /// pathspecs following `--`.
    fn operands(&self, after_double_dash: bool) -> Vec<(u32, &Word)> {
        self.operands_past_values(&[], after_double_dash)
    }

    /// [`Self::operands`] for a subcommand whose `value_flags` each take the
    /// next word as their value, which is then not an operand.
    fn operands_past_values(
        &self,
        value_flags: &'static [&'static str],
        after_double_dash: bool,
    ) -> Vec<(u32, &Word)> {
        let argv = &self.ctx.argv[self.rest_offset as usize - 1..];
        let scanned = self.parsed().map_or_else(
            || {
                scan_literal(
                    argv,
                    &FlagSpec {
                        value_flags,
                        known_flags: &[],
                        allow_abbreviation: false,
                    },
                )
            },
            |parsed| parsed.args,
        );
        scanned
            .operands
            .into_iter()
            .filter(|(index, word)| {
                word.as_literal() != Some("--")
                    && !(word.as_literal() == Some("-")
                        && scanned.dashdash.is_none_or(|dd| *index < dd))
                    && (!after_double_dash || scanned.dashdash.is_some_and(|dd| *index > dd))
            })
            .map(|(index, word)| (self.rest_offset - 1 + index, word))
            .collect()
    }

    fn repo_global_nodes(&self, builder: &mut PlanBuilder) -> Vec<ProvenanceRef> {
        if !self.ctx.tracks_host_context_environment() {
            return Vec::new();
        }
        let base_contributes =
            self.globals.work_tree.as_ref().is_none_or(|worktree| {
                fs_word_uses_cwd(&worktree.word, self.ctx.nest.path_platform)
            }) || self.globals.git_dir.as_ref().is_some_and(|git_dir| {
                fs_word_uses_cwd(&git_dir.word, self.ctx.nest.path_platform)
            });
        let mut nodes = Vec::new();
        if base_contributes && let Some(repo_dir) = &self.globals.repo_dir {
            nodes.push(fs_arg_node(
                builder,
                self.ctx,
                repo_dir.index,
                &repo_dir.word,
            ));
        }
        nodes.extend(
            self.globals
                .work_tree
                .iter()
                .chain(&self.globals.git_dir)
                .map(|path| fs_arg_node(builder, self.ctx, path.index, &path.word)),
        );
        nodes
    }

    fn repo_effect(&self, builder: &mut PlanBuilder, operation: &str, attributes: Attrs) {
        self.repo_effect_slot(builder, operation, attributes);
    }

    /// A worktree transition requires a known selected repository and index,
    /// plus configuration that preserves the modeled operation.
    fn worktree_transition(&self, attributes: &mut Attrs, transition: &str) {
        if git_repository::content_repository_locations(self).is_some()
            && supplied_config_preserves_discard(self)
            && !self.globals.discard_options_widen
            && !self.globals.no_replace_objects
            && !self.globals.exec_path_override
            && !global_options(&self.ctx.argv[..self.rest_offset as usize - 1])
                .args
                .has(&["-p", "--paginate"])
            && [
                "GIT_EXTERNAL_DIFF",
                "GIT_DIFF_OPTS",
                "GIT_SSH",
                "GIT_SSH_COMMAND",
            ]
            .iter()
            .all(|name| self.ctx.environment_value(name).is_none())
        {
            attributes.insert(
                "worktree_transition".into(),
                AttrValue::String(transition.into()),
            );
        }
    }

    /// `attributes`, with the pathspec modes of a discard, on which what its
    /// patterns reach depends, and whether configuration this invocation
    /// sets (`-c`, the environment's settings, an earlier `git config` write)
    /// or a global option changes what the ordinary Git observation reads.
    fn discard_attributes(&self, operation: &str, mut attributes: Attrs) -> Attrs {
        // Git state observations use the same explicit locations as content
        // selections, rather than discovering from the ordinary worktree.
        let tracked_delete = operation == "filesystem.delete"
            && attributes.get("tracked_only") == Some(&AttrValue::Bool(true));
        if operation.starts_with("git.") || tracked_delete {
            match git_repository::content_repository_locations(self) {
                Some(locations) => {
                    if tracked_delete && !locations.is_empty() {
                        if let Some(cwd) = &self.cwd {
                            attributes.insert(
                                "git_state_directory".into(),
                                AttrValue::String(cwd.clone()),
                            );
                        } else {
                            attributes
                                .insert("git_repository_unknown".into(), AttrValue::Bool(true));
                        }
                    }
                    attributes.extend(locations);
                }
                None => {
                    // A named worktree still establishes its root even when
                    // another selector defeats the repository-state proof.
                    if !git_repository::top_discovered(self)
                        && let Some(ResourceExpr::Concrete {
                            identity: ResourceIdentity::FsPath { path },
                        }) = worktree_resource(&self.repo)
                        && crate::paths::is_absolute(path)
                    {
                        attributes
                            .insert("content_work_tree".into(), AttrValue::String(path.clone()));
                    }
                    attributes.insert("git_repository_unknown".into(), AttrValue::Bool(true));
                }
            }
        }
        let worktree = matches!(
            operation,
            "git.worktree_discard"
                | "git.worktree_discard_request"
                | "git.clean_request"
                | "git.reset_request"
        );
        if worktree
            || matches!(
                operation,
                "git.ref_delete_request"
                    | "git.recovery_destroy_request"
                    | "git.history_rewrite_request"
            )
            || operation == "filesystem.delete"
                && attributes.get("force") == Some(&AttrValue::Bool(true))
        {
            if self.globals.no_replace_objects {
                attributes.insert("no_replace_objects".into(), AttrValue::Bool(true));
            }
            if attributes.get("git_repository_unknown") == Some(&AttrValue::Bool(true))
                || self.globals.discard_options_widen
                || !supplied_config_preserves_discard(self)
            {
                attributes.insert("discard_state_override".into(), AttrValue::Bool(true));
            }
        }
        if worktree && operation != "git.reset_request" {
            insert_pathspec_options(&mut attributes, self);
        }
        if operation == "git.worktree_discard_request" && !self.discard_controls_known() {
            attributes.insert("options_unknown".into(), AttrValue::Bool(true));
        }
        attributes
    }

    fn request_effect(&self, builder: &mut PlanBuilder, operation: &str, attributes: Attrs) {
        let mut attributes = self.discard_attributes(operation, attributes);
        attributes
            .entry("active".into())
            .or_insert(AttrValue::Bool(true));
        attributes
            .entry("abort".into())
            .or_insert(AttrValue::Bool(false));
        attributes
            .entry("dry_run".into())
            .or_insert(AttrValue::Bool(false));
        let mut antecedents = self.ctx.arg_antecedents(self.sub_index);
        if repo_uses_cwd(self.globals, self.ctx.nest.path_platform) {
            antecedents.extend(self.ctx.cwd_node);
        }
        let arg = builder.node(
            ProvenanceKind::Argument {
                index: self.sub_index,
            },
            &antecedents,
        );
        let mut provenance = vec![arg];
        provenance.extend(self.repo_global_nodes(builder));
        provenance.push(self.model_node);
        builder.effect(Effect {
            request_assurance: effinterp_proto::RequestAssurance::Exact,
            id: Default::default(),
            operation: Operation::new(operation),
            resource: self.repo.clone(),
            attributes,
            modality: Modality::MustOnSuccess,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: effinterp_proto::ExecutionNodeRef(0),
            provenance,
        });
    }

    /// A repository-scoped effect, reporting its slot so a transfer emitter
    /// can pair the endpoint it just produced.
    fn repo_effect_slot(
        &self,
        builder: &mut PlanBuilder,
        operation: &str,
        attributes: Attrs,
    ) -> Option<u32> {
        let attributes = self.discard_attributes(operation, attributes);
        let mut antecedents = self.ctx.arg_antecedents(self.sub_index);
        if repo_uses_cwd(self.globals, self.ctx.nest.path_platform) {
            antecedents.extend(self.ctx.cwd_node);
        }
        let arg = builder.node(
            ProvenanceKind::Argument {
                index: self.sub_index,
            },
            &antecedents,
        );
        let mut provenance = vec![arg];
        provenance.extend(self.repo_global_nodes(builder));
        provenance.push(self.model_node);
        builder.effect(Effect {
            request_assurance: effinterp_proto::RequestAssurance::Conservative,
            id: Default::default(),
            operation: Operation::new(operation),
            resource: self.repo.clone(),
            attributes,
            modality: Modality::May,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: effinterp_proto::ExecutionNodeRef(0),
            provenance,
        })
    }

    /// A filesystem effect on a repository path operand. The returned slot
    /// lets a transfer emitter pair the endpoint it just produced.
    fn filesystem_path_effect(
        &self,
        builder: &mut PlanBuilder,
        index: u32,
        path: &Word,
        operation: &str,
        mut attributes: Attrs,
    ) -> Option<u32> {
        if operation == "filesystem.write" {
            attributes.extend(program_output_attrs());
        }
        let attributes = self.discard_attributes(operation, attributes);
        let resource = if is_worktree_root_pathspec(self, path) {
            worktree_resource(&self.repo)?.clone()
        } else {
            resolve_fs_word(path, self.cwd.as_deref())
        };
        fs_arg_effect(
            builder,
            self.ctx,
            self.model_node,
            index,
            path,
            operation,
            resource,
            attributes,
        )
    }

    /// A filesystem effect on the entry a path operand names exactly, as
    /// the source of a rename is named: the request is that entry, not a
    /// selection the command may widen.
    fn exact_filesystem_path_effect(
        &self,
        builder: &mut PlanBuilder,
        index: u32,
        path: &Word,
        operation: &str,
        attributes: Attrs,
    ) -> Option<u32> {
        let provenance = vec![fs_arg_node(builder, self.ctx, index, path), self.model_node];
        builder.path_operand_effect(
            Effect {
                request_assurance: effinterp_proto::RequestAssurance::Exact,
                id: Default::default(),
                operation: Operation::new(operation),
                resource: resolve_fs_word(path, self.cwd.as_deref()),
                attributes,
                modality: Modality::May,
                realm: effinterp_proto::ExecutionRealm::Host,
                condition: None,
                execution: effinterp_proto::ExecutionNodeRef(0),
                provenance,
            },
            path,
        )
    }

    fn object_read(
        &self,
        builder: &mut PlanBuilder,
        index: u32,
        object: &str,
        mut attributes: Attrs,
        disclosure: &str,
    ) {
        let mut provenance = vec![self.model_node, arg_node(builder, self.ctx, index)];
        provenance.extend(self.repo_global_nodes(builder));
        provenance.extend(self.ctx.cwd_node);
        // Colons inside reflog dates or commit-message selectors are not the
        // separator between a revision and its tree path.
        let mut braces: usize = 0;
        let selector = object.char_indices().find_map(|(index, c)| match c {
            '{' => {
                braces += 1;
                None
            }
            '}' => {
                braces = braces.saturating_sub(1);
                None
            }
            ':' if braces == 0 => Some((&object[..index], &object[index + 1..])),
            _ => None,
        });
        if let Some((revision, path)) = selector.filter(|(revision, path)| {
            !revision.is_empty() && !path.is_empty() && !path.starts_with('/')
        }) {
            // This is a path within the selected Git tree, not a host file.
            attributes.insert("revision".into(), AttrValue::String(revision.into()));
            attributes.insert("path".into(), AttrValue::String(path.into()));
            attributes.insert("historical".into(), AttrValue::Bool(true));
            attributes.insert("disclosure".into(), AttrValue::String(disclosure.into()));
        }
        builder.effect(Effect {
            request_assurance: effinterp_proto::RequestAssurance::Conservative,
            id: Default::default(),
            operation: Operation::new("git.read"),
            resource: self.repo.clone(),
            attributes: self.discard_attributes("git.read", attributes),
            modality: Modality::May,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: Default::default(),
            provenance,
        });
    }

    /// A repository read that prints one path's file content. `path` names
    /// the operand as written, the way an object selector's tree path does;
    /// `historical` separates recorded content from the working tree.
    fn path_read(
        &self,
        builder: &mut PlanBuilder,
        index: u32,
        path: &Word,
        historical: bool,
    ) -> Option<u32> {
        let Some(text) = path.as_literal() else {
            return self.repo_effect_slot(builder, "git.read", Attrs::new());
        };
        let mut provenance = vec![self.model_node, arg_node(builder, self.ctx, index)];
        provenance.extend(self.repo_global_nodes(builder));
        provenance.extend(self.ctx.cwd_node);
        builder.effect(Effect {
            request_assurance: effinterp_proto::RequestAssurance::Conservative,
            id: Default::default(),
            operation: Operation::new("git.read"),
            resource: self.repo.clone(),
            attributes: self.discard_attributes(
                "git.read",
                Attrs::from([
                    ("path".into(), AttrValue::String(text.into())),
                    ("historical".into(), AttrValue::Bool(historical)),
                    ("disclosure".into(), AttrValue::String("contents".into())),
                ]),
            ),
            modality: Modality::May,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: Default::default(),
            provenance,
        })
    }

    fn git_path_effect(
        &self,
        builder: &mut PlanBuilder,
        index: u32,
        path: &Word,
        operation: &str,
        attributes: Attrs,
    ) {
        let attributes = self.discard_attributes(operation, attributes);
        let ResourceExpr::Concrete {
            identity:
                ResourceIdentity::GitRepository {
                    worktree, git_dir, ..
                },
        } = self.repo.clone()
        else {
            return;
        };
        let pathspec = if is_worktree_root_pathspec(self, path) {
            resolve_fs_word(&Word::literal("."), Some(""))
        } else {
            resolve_fs_word(path, Some(""))
        };
        let resource = ResourceExpr::Concrete {
            identity: ResourceIdentity::GitRepository {
                worktree,
                git_dir,
                pathspec: Some(Box::new(pathspec)),
            },
        };
        let mut provenance = vec![arg_node(builder, self.ctx, index)];
        if self.ctx.tracks_host_context_environment()
            && repo_uses_cwd(self.globals, self.ctx.nest.path_platform)
        {
            provenance.extend(self.ctx.cwd_node);
        }
        provenance.extend(self.repo_global_nodes(builder));
        provenance.push(self.model_node);
        builder.effect(Effect {
            request_assurance: effinterp_proto::RequestAssurance::Conservative,
            id: Default::default(),
            operation: Operation::new(operation),
            resource,
            attributes,
            modality: Modality::May,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: effinterp_proto::ExecutionNodeRef(0),
            provenance,
        });
    }

    fn hooks_boundary(&self, builder: &mut PlanBuilder) {
        builder.boundary(Boundary {
            reason: BoundaryReason::UNMODELED_HOOKS,
            class: BoundaryClass::Unmodeled,
            scope: BoundaryScope::Environment,
            affected_resource: None,
            callee: None,
            domains: vec![Domain::new("process")],
            provenance: vec![self.model_node],
            limit: None,
            detail: Some("git hooks may run arbitrary programs".to_string()),
        });
    }

    /// Where git runs hooks: the directory it takes them from, which is
    /// `core.hooksPath` as the invocation's own settings or else the global
    /// and repository config files set it, by default the git dir's
    /// `hooks`; and the work tree's top level, the hooks' working directory
    /// and the start of a relative `core.hooksPath`, when the configuration
    /// establishes it. Without one, a relative value the invocation sets
    /// starts at `cwd`. `None` when the configuration leaves the directory
    /// open.
    fn hook_site(&self, builder: &mut PlanBuilder, cwd: &str) -> Option<(String, Option<String>)> {
        let files = file_configs(
            builder,
            self.ctx,
            self.globals,
            self.model_node,
            self.sub_index,
        )
        .ok()
        .flatten();
        let top = files
            .as_ref()
            .and_then(|(config, entries)| self.hook_top(config, entries));
        let (configured, base) =
            if let Some(Some(configured)) = config_value(self.globals, "core.hooksPath") {
                (
                    configured,
                    Some(top.clone().unwrap_or_else(|| cwd.to_string())),
                )
            } else {
                let (config, entries) = files.as_ref()?;
                let found = entry_values(
                    entries.iter().chain(&self.globals.configs),
                    "core.hooksPath",
                );
                if found.unknown {
                    return None;
                }
                let Some(configured) = found.certain() else {
                    // Every value is a possible one: none is set, or only an
                    // earlier `git config` write may have set one.
                    if !found.values.is_empty() {
                        return None;
                    }
                    let dir = format!("{}/hooks", config.strip_suffix("/config")?);
                    return Some((dir, top));
                };
                (configured?, top.clone())
            };
        let dir = if let Some(rest) = configured.strip_prefix("~/") {
            let Some(ResourceExpr::Literal { value: home }) = self.ctx.environment_value("HOME")
            else {
                return None;
            };
            format!("{}/{rest}", home.trim_end_matches('/'))
        } else if configured.starts_with(['~', '%']) {
            // `~user/` and `%(prefix)/` expand to directories not observed here.
            return None;
        } else if configured.starts_with('/') {
            configured.to_string()
        } else {
            crate::paths::join_cwd(base.as_deref()?, configured)
        };
        Some((dir, top))
    }

    /// The work tree's top level for the repository config at `config`:
    /// the directory holding its `.git`, unless the invocation names its
    /// repository or work tree another way, or the configuration, `entries`
    /// beneath the invocation's own, may move or remove the work tree.
    fn hook_top(&self, config: &str, entries: &[ConfigEntry]) -> Option<String> {
        if self.globals.git_dir.is_some()
            || self.globals.work_tree.is_some()
            || ["GIT_DIR", "GIT_WORK_TREE"]
                .iter()
                .any(|name| self.ctx.environment_value(name).is_some())
            || entries.iter().chain(&self.globals.configs).any(|entry| {
                entry.unobserved
                    || entry.key.is_empty()
                    || entry.key.eq_ignore_ascii_case("core.worktree")
                    || entry.key.eq_ignore_ascii_case("core.bare")
                        && entry.value.as_deref().and_then(git_bool) != Some(false)
            })
        {
            return None;
        }
        config.strip_suffix("/.git/config").map(str::to_string)
    }

    fn pre_commit_hook(&self, builder: &mut PlanBuilder, parsed: &Scanned<'_>) {
        if git_help_requested(parsed)
            || git_content_selection::commit_is_dry_run(parsed)
            || parsed_effective_flag(parsed, &["--no-verify", "-n"], &["--verify"])
        {
            return;
        }
        self.worktree_hook(builder, "pre-commit", false);
    }

    fn worktree_hook(&self, builder: &mut PlanBuilder, name: &str, written_only: bool) {
        let Some(cwd) = self.cwd.as_deref().or(self.ctx.runtime_cwd) else {
            if !written_only {
                self.hooks_boundary(builder);
            }
            return;
        };
        // Git hook convention names use git-{name}-hook@2, e.g. git-pre-commit-hook@2.
        let selector = ExecutionSelector::Convention {
            name: format!("git-{name}-hook@2"),
        };
        let Some((hook_dir, top)) = self.hook_site(builder, cwd) else {
            if written_only {
                return;
            }
            crate::models::common::runtime_unobserved_input(
                builder,
                self.ctx,
                "core.hooksPath",
                ExecutionInputRole::UnexpectedSelected,
                ExecutionPhase::VcsHook,
                selector,
                effinterp_proto::ExecutionInputReason::Ambiguous,
            );
            return;
        };
        // Git runs a hook at the work tree's top level, wherever the commit
        // was started. Without an established top level the hook keeps the
        // commit's own directory.
        let hook_ctx = top.as_deref().map(|top| InvocationCtx {
            cwd: Some(top),
            cwd_resource: Some(crate::value::fs_path_resource(top)),
            runtime_cwd: Some(top),
            cwd_node: None,
            model_stack: self.ctx.model_stack.clone(),
            ..*self.ctx
        });
        let path = format!("{hook_dir}/{name}");
        let windows = builder.path_platform() == effinterp_proto::PathPlatform::Windows;
        let written =
            builder.executable_was_written(&crate::value::fs_path_resource(&path), windows);
        if written && !windows {
            // A content write retains an existing mode and creates a new
            // file without execute bits. Check the state at the Git launch.
            let executable = builder
                .written_executable_mode(&path, &mut Vec::new())
                .unwrap_or_else(|| match builder.budget().observe_path(&path) {
                    effinterp_proto::ObservationOutcome::Path(fact) => fact.executable,
                    _ => None,
                });
            if executable != Some(true) {
                return;
            }
        } else if written_only && !written {
            return;
        }
        runtime_searched_source(
            builder,
            hook_ctx.as_ref().unwrap_or(self.ctx),
            self.model_node,
            name,
            vec![path],
            ExecutionInputRole::UnexpectedSelected,
            ExecutionPhase::VcsHook,
            selector,
            if windows {
                RuntimeSourceLanguage::Executable
            } else {
                RuntimeSourceLanguage::ShellExecutable
            },
            false,
        );
    }

    /// The remote endpoint interaction for a transfer with a Git remote. The
    /// returned slot lets the caller pair it with the repository side.
    fn remote_network(&self, builder: &mut PlanBuilder, operation: &str) -> Option<u32> {
        // The remote's endpoint lives in config unless given as a URL.
        let push_scan = (operation == "network.upload").then(|| PushArgs::scan(self));
        let operands = if let Some(push_scan) = &push_scan {
            push_scan
                .remote
                .filter(|_| push_scan.complete)
                .into_iter()
                .collect()
        } else {
            let mut operands = self.operands(false);
            if matches!(
                self.ctx.argv[self.sub_index as usize].as_literal(),
                Some("clone" | "pull" | "fetch")
            ) {
                operands.truncate(1);
            }
            operands
        };
        let endpoint = operands.iter().find_map(|(index, word)| {
            word.as_literal()
                .and_then(parse_network_endpoint_operand)
                .map(|identity| (*index, identity))
        });
        let resource = match &endpoint {
            Some((_, identity)) => ResourceExpr::Concrete {
                identity: identity.clone(),
            },
            None => unresolved_resource("network"),
        };
        let arg = arg_node(builder, self.ctx, self.sub_index);
        let mut provenance = vec![arg];
        if self.ctx.tracks_host_context_environment() {
            match &endpoint {
                Some((index, _)) => provenance.push(arg_node(builder, self.ctx, *index)),
                // An operand the shell computes may be the endpoint, also
                // where the push arguments were not read in full.
                None => {
                    for (index, word) in &self.operands(false) {
                        if word.as_literal().is_none() {
                            provenance.push(arg_node(builder, self.ctx, *index));
                        }
                    }
                }
            }
        }
        provenance.push(self.model_node);
        let slot = builder.effect(Effect {
            request_assurance: effinterp_proto::RequestAssurance::Conservative,
            id: Default::default(),
            operation: Operation::new(operation),
            resource,
            attributes: Default::default(),
            modality: Modality::May,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: effinterp_proto::ExecutionNodeRef(0),
            provenance,
        });
        // A remote named rather than spelled as a URL takes its endpoint from
        // configuration. The files are not read, so the unresolved endpoint
        // above stands for them; a URL this call's own configuration or an
        // earlier `git remote add` in the subject may have set is one more
        // endpoint the transfer may reach. A transfer that names no remote
        // goes to the branch's own, which is `origin` wherever the branch
        // records none, so a URL set for `origin` is one it may reach too.
        let unnamed = operands.is_empty() && push_scan.as_ref().is_none_or(|scan| scan.complete);
        if endpoint.is_none()
            && let Some(name) = operands
                .first()
                .and_then(|(_, word)| word.as_literal())
                .or(unnamed.then_some("origin"))
        {
            let variables: &[&str] = if operation == "network.upload" {
                &["pushurl", "url"]
            } else {
                &["url"]
            };
            let mut configured = Vec::new();
            for variable in variables {
                for identity in config_values(self.globals, &format!("remote.{name}.{variable}"))
                    .values
                    .into_iter()
                    .flatten()
                    .filter_map(parse_network_endpoint_operand)
                {
                    if !configured.contains(&identity) {
                        configured.push(identity);
                    }
                }
            }
            for identity in configured {
                builder.effect(Effect {
                    request_assurance: effinterp_proto::RequestAssurance::Conservative,
                    id: Default::default(),
                    operation: Operation::new(operation),
                    resource: ResourceExpr::Concrete { identity },
                    attributes: Default::default(),
                    modality: Modality::May,
                    realm: effinterp_proto::ExecutionRealm::Host,
                    condition: None,
                    execution: effinterp_proto::ExecutionNodeRef(0),
                    provenance: vec![arg, self.model_node],
                });
            }
        }
        builder.declare_coverage(Domain::new("network"), CoverageLevel::Full);
        slot
    }
}

/// The git subcommand dispatch table: plans the effects of subcommand `sub`.
/// Arm order is the contract: a guarded arm (a read form, `submodule add`)
/// takes the subcommand before the plain arm of the same name below it.
fn dispatch(builder: &mut PlanBuilder, sub: &str, s: &SubCtx) {
    match sub {
        "merge-base" | "ls-tree" | "diff-tree" | "show-ref" => tree_or_ref_query(builder, sub, s),
        "archive" => archive(builder, s),
        "cat-file" => cat_file(builder, s),
        "show"
            if {
                let objects = shown_objects(s);
                !objects.is_empty() && objects.len() == s.operands(false).len()
            } =>
        {
            record_shown_object_reads(builder, s);
        }
        "diff" if diff_no_index(s.rest) || implicit_no_index(s) => {
            diff_no_index_files(builder, sub, s)
        }
        "status" | "log" | "diff" | "show" | "blame" | "rev-parse" | "describe" | "shortlog"
        | "ls-files" | "grep" | "rev-list" | "name-rev" | "whatchanged" | "branch" | "tag"
        | "remote" | "stash" | "reflog" | "config" | "worktree"
            if is_read_form(sub, s) =>
        {
            if sub == "ls-files" {
                git_listed_paths::record_ls_files_printed_paths(builder, s);
            }
            read_form(builder, sub, s)
        }
        // git-stage(1) is a synonym for git-add.
        "add" | "stage" => git_add(builder, s),
        "rm" => git_rm(builder, s),
        "mv" => git_mv(builder, s),
        "commit" => {
            let parsed = git_content_selection::commit_options(s);
            if git_content_selection::commit_is_dry_run(&parsed) {
                s.repo_effect(builder, "git.read", Attrs::new());
                return;
            }
            let no_verify = parsed_effective_flag(&parsed, &["-n", "--no-verify"], &["--verify"]);
            // What a commit takes from the work tree it stages first, as
            // `git add` does.
            if let Some(mut selection) =
                git_content_selection::content_selection(builder, "commit", s)
            {
                selection.extend(crate::models::common::program_input_attrs());
                s.repo_effect(builder, "git.read", selection);
            }
            if parsed_effective_flag(&parsed, &["--amend"], &["--no-amend"]) {
                s.repo_effect(
                    builder,
                    "git.history_rewrite",
                    attrs(&[("amend", true), ("no_verify", no_verify)]),
                );
                // No option but `--dry-run` keeps an amend from replacing the
                // tip, so the request stands whatever else the command spells,
                // unless it asks for help, which Git prints instead. An option
                // the model does not know, or a known one spelled in a way it
                // does not read, marks it, and Nah never proves it loses
                // nothing.
                let mut request = request_attrs(&[
                    ("amend", true),
                    ("no_verify", no_verify),
                    ("dry_run", false),
                    ("target_complete", git_controls_known(&parsed)),
                ]);
                if !git_options_known(&parsed) {
                    request.insert("options_unknown".into(), AttrValue::Bool(true));
                }
                request.insert(
                    "history_operation".into(),
                    AttrValue::String("amend".into()),
                );
                if !git_help_requested(&parsed) {
                    s.request_effect(builder, "git.history_rewrite_request", request);
                }
            } else {
                s.repo_effect(
                    builder,
                    "git.ref_update",
                    attrs(&[("no_verify", no_verify)]),
                );
            }
            git_message::commit_message(builder, s, &parsed);
            s.pre_commit_hook(builder, &parsed);
            // prepare-commit-msg, commit-msg, and post-commit remain outside
            // the modeled pre-commit selector, including under --no-verify.
            s.hooks_boundary(builder);
        }
        "checkout" | "restore" | "switch" => {
            checkout(builder, sub, s);
            if sub != "restore"
                && builder.argument_positions.is_none()
                && builder.wrote_source_named("post-checkout")
                && s.parsed()
                    .is_some_and(|parsed| parsed.args.unknown_flags.is_empty())
                && (sub != "checkout" || !checkout_in_patch_mode(s))
            {
                s.worktree_hook(builder, "post-checkout", true);
            }
        }
        "reset" => reset(builder, s),
        "clean" => clean(builder, s),
        "branch" => branch_or_tag(builder, sub, s),
        "tag" => {
            branch_or_tag(builder, sub, s);
            git_message::tag_message(builder, s);
        }
        "push" => push(builder, s),
        "fetch" | "pull" => fetch_or_pull(builder, sub, s),
        // Cloning downloads the remote into a new local directory.
        "clone" => {
            let request = clone_request(builder, s);
            s.repo_effect(builder, "git.remote_sync", request);
            let source = s.remote_network(builder, "network.download");
            clone_destination(builder, s, &s.operands(false), source);
        }
        "submodule"
            if s.operands(false).first().and_then(|(_, w)| w.as_literal()) == Some("add") =>
        {
            submodule_add(builder, s)
        }
        "gc" => gc(builder, s),
        "reflog" => reflog(builder, s),
        "rebase" | "filter-branch" | "filter-repo" => history_rewrite(builder, sub, s),
        "stash" => stash(builder, s),
        "init" => {
            let target = s
                .operands(false)
                .first()
                .map(|(i, w)| (*i, (*w).clone()))
                .unwrap_or((s.sub_index, Word::literal(".")));
            s.filesystem_path_effect(
                builder,
                target.0,
                &target.1,
                "filesystem.create",
                Attrs::new(),
            );
        }
        "config" => {
            // is_read_form filtered pure reads.
            let attributes = record_config_write(builder, s);
            s.repo_effect(builder, "git.config_write", attributes);
            // A lookup the model takes for a write prints values all the
            // same.
            printed_configuration(builder, sub, s);
        }
        "remote" => remote(builder, s),
        "worktree" => worktree(builder, s),
        "update-ref"
            if s.parsed()
                .expect("update-ref has an option table")
                .args
                .has(&["--stdin"]) =>
        {
            if !update_ref_stdin(builder, s) {
                unmodeled_subcommand_boundary(
                    builder,
                    s,
                    "git update-ref --stdin input is not a literal list of ref commands",
                );
            }
        }
        "update-ref"
            if s.operands(false).len()
                >= if s
                    .parsed()
                    .expect("update-ref has an option table")
                    .args
                    .has(&["-d"])
                {
                    1
                } else {
                    2
                } =>
        {
            update_ref(builder, s)
        }
        "submodule"
            if s.operands(false).first().and_then(|(_, w)| w.as_literal()) == Some("deinit") =>
        {
            submodule_deinit(builder, s)
        }
        "read-tree" => {
            if !read_tree(builder, s) {
                unmodeled_subcommand_boundary(builder, s, "git read-tree form is not modeled");
            }
        }
        "checkout-index" => {
            if !checkout_index(builder, s) {
                unmodeled_subcommand_boundary(builder, s, "git checkout-index form is not modeled");
            }
        }
        "send-pack" => {
            if !send_pack(builder, s) {
                unmodeled_subcommand_boundary(builder, s, "git send-pack form is not modeled");
            }
        }
        "submodule"
            if s.operands(false).first().and_then(|(_, w)| w.as_literal()) == Some("foreach") =>
        {
            if !submodule_foreach(builder, s) {
                unmodeled_subcommand_boundary(
                    builder,
                    s,
                    "git submodule foreach options are not statically known",
                );
            }
        }
        "submodule" => {
            let operands = s.operands(false);
            let action = operands.first().and_then(|(_, word)| word.as_literal());
            match action {
                None | Some("status" | "summary") => {
                    s.repo_effect(builder, "git.read", Attrs::new())
                }
                Some("init" | "sync" | "set-branch" | "set-url") => {
                    s.repo_effect(builder, "git.config_write", Attrs::new());
                }
                Some("update" | "absorbgitdirs") => {
                    s.repo_effect(builder, "git.worktree_write", Attrs::new());
                }
                _ => {
                    unmodeled_subcommand_boundary(builder, s, "git submodule action is not modeled")
                }
            }
        }
        "repack" => {
            if !repack(builder, s) {
                unmodeled_subcommand_boundary(
                    builder,
                    s,
                    "git repack form that keeps unreachable objects is not modeled",
                );
            }
        }
        "maintenance" => {
            if !maintenance(builder, s) {
                unmodeled_subcommand_boundary(builder, s, "git maintenance form is not modeled");
            }
        }
        "apply" => git_apply::apply(builder, s),
        "merge" | "cherry-pick" | "revert" | "am" => {
            let parsed = s
                .parsed()
                .expect("sequencer command has an option table")
                .args;
            if parsed.has(&["--show-current-patch"]) {
                s.repo_effect(builder, "git.read", Attrs::new());
                return;
            }
            if !parsed_effective_flag(&parsed, &["--quit"], &["--no-quit"]) {
                s.repo_effect(builder, "git.worktree_write", Attrs::new());
                let updates_ref = match sub {
                    "merge" => {
                        let squash =
                            parsed_effective_flag(&parsed, &["--squash"], &["--no-squash"]);
                        let no_commit =
                            parsed_effective_flag(&parsed, &["--no-commit"], &["--commit"]);
                        let no_ff =
                            parsed_effective_flag(&parsed, &["--no-ff"], &["--ff", "--ff-only"]);
                        !squash && (!no_commit || !no_ff)
                    }
                    "cherry-pick" | "revert" => {
                        !parsed_effective_flag(&parsed, &["-n", "--no-commit"], &["--commit"])
                    }
                    _ => true,
                };
                if updates_ref {
                    s.repo_effect(builder, "git.ref_update", Attrs::new());
                }
                if sub == "merge" {
                    git_message::merge_message(builder, s);
                }
                s.hooks_boundary(builder);
            }
        }
        "bisect" => git_bisect::bisect(builder, s),
        "symbolic-ref" => git_ref_update::symbolic_ref(builder, s),
        "notes" => git_message::notes(builder, s),
        "commit-tree" => git_message::commit_tree(builder, s),
        "prune" => prune(builder, s),
        _ => unmodeled_subcommand_boundary(
            builder,
            s,
            &format!("git subcommand {sub:?} (possibly an alias)"),
        ),
    }
}

fn git_option_boundary(
    builder: &mut PlanBuilder,
    model_node: ProvenanceRef,
    sub: &str,
    name: &str,
) {
    builder.boundary(git_option_gap(model_node, sub, name));
}

fn git_option_gap(model_node: ProvenanceRef, sub: &str, name: &str) -> Boundary {
    Boundary {
        reason: BoundaryReason::MODEL_COVERAGE,
        class: BoundaryClass::Unmodeled,
        scope: BoundaryScope::Invocation,
        affected_resource: None,
        callee: None,
        domains: vec![Domain::new("git")],
        provenance: vec![model_node],
        limit: None,
        detail: Some(format!(
            "git {sub} {name} changes behavior the model does not resolve"
        )),
    }
}

fn unmodeled_subcommand_boundary(builder: &mut PlanBuilder, s: &SubCtx, detail: &str) {
    builder.boundary(Boundary {
        reason: BoundaryReason::UNMODELED_SUBCOMMAND,
        class: BoundaryClass::Unmodeled,
        scope: BoundaryScope::Invocation,
        affected_resource: None,
        callee: None,
        domains: ALL_DOMAINS.iter().map(|d| Domain::new(*d)).collect(),
        provenance: vec![s.model_node],
        limit: None,
        detail: Some(detail.to_string()),
    });
    for domain in ["environment", "network"] {
        builder.declare_coverage(Domain::new(domain), CoverageLevel::None);
    }
}

fn unresolved_alias_boundary(builder: &mut PlanBuilder, model_node: ProvenanceRef, detail: &str) {
    builder.boundary(Boundary {
        reason: BoundaryReason::UNRESOLVED_ALIAS,
        class: BoundaryClass::Unresolved,
        scope: BoundaryScope::Invocation,
        affected_resource: None,
        callee: None,
        domains: ALL_DOMAINS.iter().map(|d| Domain::new(*d)).collect(),
        provenance: vec![model_node],
        limit: None,
        detail: Some(detail.to_string()),
    });
    for domain in ["environment", "network"] {
        builder.declare_coverage(Domain::new(domain), CoverageLevel::None);
    }
}

fn git_argument_boundary(builder: &mut PlanBuilder, s: &SubCtx, detail: &str) {
    builder.boundary(Boundary {
        reason: BoundaryReason::UNRECOGNIZED_ARGUMENTS,
        class: BoundaryClass::Unmodeled,
        scope: BoundaryScope::Invocation,
        affected_resource: Some(s.repo.clone()),
        callee: None,
        domains: vec![Domain::new("git")],
        provenance: vec![s.model_node],
        limit: None,
        detail: Some(detail.into()),
    });
}
