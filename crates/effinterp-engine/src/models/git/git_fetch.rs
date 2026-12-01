//! git transfers from a remote into the repository: `git fetch`,
//! `git pull` and the directory a `git clone` writes.

use effinterp_proto::{AttrValue, ResourceIdentity};

use crate::builder::PlanBuilder;
use crate::models::common::{Attrs, attrs};
use crate::models::net::parse_network_endpoint_operand;
use crate::resource_transfer::TransferBinding;
use crate::word::Word;

use super::git_config::{ConfigEntry, git_bool};
use super::git_options::{git_controls_known, git_option_values_known, parsed_effective_flag};
use super::{SubCtx, git_argument_boundary, git_option_boundary, request_attrs};

/// Fetching moves objects from the remote into the repository: the
/// remote read pairs with the most atomic local destination the modeled
/// operation has — a pull's worktree write, otherwise the repository
/// sync itself.
pub(super) fn fetch_or_pull(builder: &mut PlanBuilder, sub: &str, s: &SubCtx) {
    let mode = (sub == "pull").then(|| pull_mode(s));
    if let Some(PullMode::DryRun) = mode {
        s.remote_network(builder, "network.download");
        return;
    }
    let fetch_options =
        (sub == "fetch").then(|| s.parsed().expect("fetch has an option table").args);
    if fetch_options.as_ref().is_some_and(|parsed| {
        parsed_effective_flag(parsed, &["--dry-run"], &["--no-dry-run"])
            || parsed_effective_flag(parsed, &["--negotiate-only"], &["--no-negotiate-only"])
    }) {
        s.remote_network(builder, "network.download");
        return;
    }
    let ordinary_transport = s.rest.iter().all(|word| {
        word.as_literal().is_some_and(|arg| {
            !arg.contains("::")
                && arg.split_once("://").is_none_or(|(scheme, _)| {
                    matches!(scheme, "file" | "git" | "ssh" | "http" | "https")
                })
        })
    });
    let mut fetch = attrs(&[("fetch", true)]);
    if let Some(parsed) = fetch_options
        && ordinary_transport
        && git_controls_known(&parsed)
        && parsed
            .flags
            .iter()
            .all(|flag| fetch_worktree_option(flag.name))
    {
        s.worktree_transition(&mut fetch, "fetch");
        if parsed.operands.iter().skip(1).all(|(_, word)| {
            word.as_literal().is_some_and(|refspec| {
                refspec
                    .split_once(':')
                    .is_none_or(|(_, dest)| dest.starts_with("refs/remotes/"))
            })
        }) {
            fetch.insert("preserves_stash_ref".into(), AttrValue::Bool(true));
        }
    }
    let synced = s.repo_effect_slot(builder, "git.remote_sync", fetch);
    let mut destination = synced;
    if let Some(mode) = mode {
        let mut write = Attrs::new();
        if matches!(mode, PullMode::FastForward) && ordinary_transport && !s.unmodeled_option.get()
        {
            s.worktree_transition(&mut write, "fast-forward");
        }
        destination = s.repo_effect_slot(builder, "git.worktree_write", write);
        if matches!(mode, PullMode::Unknown) || s.unmodeled_option.get() {
            git_argument_boundary(builder, s, "git pull has unresolved or rejected arguments");
        }
        if matches!(mode, PullMode::Rebase) {
            s.repo_effect(builder, "git.history_rewrite", attrs(&[("force", false)]));
            let mut request = request_attrs(&[("force", false), ("target_complete", true)]);
            request.insert("rewrite".into(), AttrValue::String("rebase".into()));
            request.insert(
                "history_operation".into(),
                AttrValue::String("rebase".into()),
            );
            request.insert("scope".into(), AttrValue::String("targeted".into()));
            request.insert("broad".into(), AttrValue::Bool(false));
            s.request_effect(builder, "git.history_rewrite_request", request);
        }
        s.hooks_boundary(builder);
    }
    let source = s.remote_network(builder, "network.download");
    if let (Some(source), Some(destination)) = (source, destination) {
        builder.transfer_binding(TransferBinding::new(source, destination));
    }
}

/// Options that can change fetched data or refs without writing the worktree.
pub(super) fn fetch_worktree_option(name: &str) -> bool {
    matches!(
        name,
        "--depth"
            | "--deepen"
            | "--shallow-since"
            | "--shallow-exclude"
            | "--all"
            | "--prune"
            | "-p"
            | "--no-tags"
            | "--tags"
            | "-t"
            | "-q"
            | "--quiet"
            | "-v"
            | "--verbose"
            | "--unshallow"
            | "--update-shallow"
    )
}

enum PullMode {
    Rebase,
    Default,
    FastForward,
    DryRun,
    Unknown,
}

fn pull_mode(s: &SubCtx) -> PullMode {
    let parsed = s.parsed().expect("pull has an option table").args;
    let certain = parsed
        .unknown_flags
        .iter()
        .all(|(index, _)| s.rest[*index as usize - 1].as_literal().is_some());
    if certain && parsed_effective_flag(&parsed, &["--dry-run"], &["--no-dry-run"]) {
        return PullMode::DryRun;
    }
    let rebase = parsed.flags.iter().rev().find_map(|flag| match flag.name {
        "--no-rebase" => Some(PullMode::Default),
        "-r" | "--rebase" => Some(match flag.value.as_ref() {
            None => PullMode::Rebase,
            Some(value) => match value.as_literal() {
                Some(value) if git_bool(value) == Some(false) => PullMode::Default,
                Some(_) => PullMode::Rebase,
                None => PullMode::Unknown,
            },
        }),
        _ => None,
    });
    if !certain
        || rebase.is_none()
            && s.globals.configs.iter().any(|ConfigEntry { key, .. }| {
                key.is_empty()
                    || key.split_once('.').is_some_and(|(section, rest)| {
                        section.eq_ignore_ascii_case("pull") && rest.eq_ignore_ascii_case("rebase")
                            || section.eq_ignore_ascii_case("branch")
                                && rest.rsplit_once('.').is_some_and(|(_, variable)| {
                                    variable.eq_ignore_ascii_case("rebase")
                                })
                    })
            })
    {
        return PullMode::Unknown;
    }
    if parsed_effective_flag(&parsed, &["--ff-only"], &["--ff", "--no-ff"]) {
        // Git gives --ff-only precedence over --rebase. Only an ordinary
        // fast-forward supplies evidence about later worktree discards.
        let changes_checkout = parsed.has(&[
            "--squash",
            "--autostash",
            "--recurse-submodules",
            "-s",
            "--strategy",
            "-X",
            "--strategy-option",
            "--upload-pack",
            "-o",
            "--server-option",
        ]);
        return if git_controls_known(&parsed) && !changes_checkout {
            PullMode::FastForward
        } else {
            PullMode::Default
        };
    }
    rebase.unwrap_or(PullMode::Default)
}

/// Clone options that narrow the objects transferred or skip checkout.
pub(super) fn clone_request(builder: &mut PlanBuilder, s: &SubCtx<'_>) -> Attrs {
    let args = s.parsed().expect("clone has an option table").args;
    let mut request = attrs(&[("clone", true)]);
    for (key, positive, negative, short) in [
        ("depth", "--depth", "--no-depth", ""),
        ("branch", "--branch", "--no-branch", "-b"),
        ("filter", "--filter", "--no-filter", ""),
    ] {
        if let Some(flag) = args
            .flags
            .iter()
            .rfind(|flag| [positive, negative, short].contains(&flag.name))
            && flag.name != negative
        {
            if let Some(value) = flag.value.as_ref().and_then(Word::as_literal) {
                request.insert(key.into(), AttrValue::String(value.into()));
            } else {
                git_option_boundary(builder, s.model_node, "clone", positive);
            }
        }
    }
    for (key, positive, negative, short) in [
        ("single_branch", "--single-branch", "--no-single-branch", ""),
        ("tags", "--tags", "--no-tags", ""),
        ("no_checkout", "--no-checkout", "--checkout", "-n"),
    ] {
        if let Some(flag) = args
            .flags
            .iter()
            .rfind(|flag| [positive, negative, short].contains(&flag.name))
        {
            request.insert(key.into(), AttrValue::Bool(flag.name != negative));
        }
    }
    request
}

/// The directory a clone of `operands` (`<url> [<dir>]`) writes, paired with
/// the download it receives.
pub(super) fn clone_destination(
    builder: &mut PlanBuilder,
    s: &SubCtx,
    operands: &[(u32, &Word)],
    source: Option<u32>,
) {
    let parsed = s.parsed().expect("clone has an option table").args;
    let worktree = clone_worktree(s);
    for flag in [
        "--separate-git-dir",
        "--template",
        "--reference",
        "--reference-if-able",
    ] {
        let options = parsed.flags.iter().rev().filter(|option| {
            option.name == flag || option.name.strip_prefix("--no-") == flag.strip_prefix("--")
        });
        let repeatable = matches!(flag, "--reference" | "--reference-if-able");
        for option in options {
            if option.name != flag {
                break;
            }
            if let (Some(at), Some(path)) = (option.value_index, &option.value)
                && path.as_literal() != Some("")
            {
                s.filesystem_path_effect(
                    builder,
                    s.sub_index + at,
                    path,
                    if flag == "--separate-git-dir" {
                        "filesystem.write"
                    } else {
                        "filesystem.read"
                    },
                    Attrs::new(),
                );
            }
            if !repeatable {
                break;
            }
        }
    }
    let bare = parsed_effective_flag(
        &parsed,
        &["--bare", "--naked"],
        &["--no-bare", "--no-naked"],
    ) || parsed_effective_flag(&parsed, &["--mirror"], &["--no-mirror"]);
    let dest = match operands {
        [_, (index, dest)] => Some((*index, (*dest).clone())),
        [(index, url)] => url.as_literal().and_then(|url| {
            let name = url.trim_end_matches('/').rsplit(['/', ':']).next()?;
            let name = name.strip_suffix(".git").unwrap_or(name);
            (!matches!(name, "" | "." | "..")).then(|| {
                let name = if bare {
                    format!("{name}.git")
                } else {
                    name.to_owned()
                };
                (*index, Word::literal(name))
            })
        }),
        _ => None,
    };
    let dest = worktree
        .as_ref()
        .map(|(index, path)| (*index, Word::literal(path)))
        .or(dest);
    if let Some((index, dest)) = dest {
        let mut attributes = Attrs::new();
        if worktree.is_some() {
            attributes.insert("git_clone_worktree".into(), AttrValue::Bool(true));
        }
        let destination =
            s.filesystem_path_effect(builder, index, &dest, "filesystem.write", attributes);
        if let (Some(source), Some(destination)) = (source, destination) {
            builder.transfer_binding(TransferBinding::new(source, destination));
        }
    }
}

/// The write names the worktree of an ordinary remote clone. Flags
/// that can relocate Git data, run additional programs, or change which word
/// is the destination supply no such evidence.
fn clone_worktree(s: &SubCtx<'_>) -> Option<(u32, String)> {
    if s.globals.git_dir.is_some()
        || s.globals.work_tree.is_some()
        || s.ctx.environment_value("GIT_DIR").is_some()
        || s.ctx.environment_value("GIT_WORK_TREE").is_some()
        || s.globals.opaque_config
        || !s.globals.configs.is_empty()
        || !s.rest.iter().all(|word| word.as_literal().is_some())
    {
        return None;
    }
    let args = s.parsed()?.args;
    if !args.unknown_flags.is_empty()
        || !git_option_values_known(&args)
        || args.flags.iter().any(|flag| {
            !matches!(
                flag.name,
                "--depth"
                    | "--branch"
                    | "-b"
                    | "--filter"
                    | "--quiet"
                    | "-q"
                    | "--verbose"
                    | "-v"
                    | "--progress"
                    | "--single-branch"
                    | "--no-single-branch"
                    | "--tags"
                    | "--no-tags"
                    | "--no-checkout"
                    | "--checkout"
                    | "-n"
            )
        })
    {
        return None;
    }
    let [(source_index, source), target @ ..] = args.operands.as_slice() else {
        return None;
    };
    let url = source.as_literal()?;
    let ResourceIdentity::NetworkEndpoint {
        scheme: Some(scheme),
        path,
        ..
    } = parse_network_endpoint_operand(url)?
    else {
        return None;
    };
    if !matches!(scheme.as_str(), "https" | "http" | "git" | "ssh") {
        return None;
    }
    let (index, path) = match target {
        [(index, target)] => (*index, target.as_literal()?),
        [] => {
            // Prove the ordinary URL basename. Git's other URL spellings
            // can require additional transformations before naming a folder.
            let path = path.as_deref()?.strip_prefix('/')?.trim_end_matches('/');
            let name = path.rsplit('/').next()?;
            if url.contains(['?', '#'])
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
            {
                return None;
            }
            (*source_index, name.strip_suffix(".git").unwrap_or(name))
        }
        _ => return None,
    };
    (!matches!(path, "" | "." | "..")).then(|| (s.rest_offset - 1 + index, path.to_owned()))
}
