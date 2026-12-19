use nah_proto::ctx::Platform;
use nah_proto::effinterp_proto::{
    AttrValue, Effect, ExecutionNodeRef, FsEntryKind, PathPlatform, Plan, ResourceExpr,
    ResourceIdentity, ResourcePattern, Subject, fold_fs_join, is_absolute_path,
};
use nah_proto::guard_host::GuardHostFacts;
use nah_proto::labels::lexical_path::{PathIdentity, fold_path_spelling};
use nah_proto::labels::{join_lexical_path, lexically_contains};

use super::{plan_git_directories, repository_path_query};

/// An observed Git code path includes hooks and config. A recursive write at
/// the observed repository top can reach both through a subtree entry.
pub(super) fn reaches_observed_git_code_path(
    plan: &Plan,
    host: &dyn GuardHostFacts,
    path: &str,
    operation: &str,
    recursive: bool,
) -> bool {
    // A recursive write of a directory (`cp -r src/. .`, `rsync -a
    // src/ .`) lands entries at any depth below it, as an extracted
    // subtree does.
    names_code_path(plan, host, path)
        || in_hook_directory(host, path)
        || recursive && operation == "filesystem.write" && reaches_repository_top(host, path)
}

/// Whether `path` names what Git runs code from: by its own spelling, or
/// below the `git_dir` a host effect of the plan names.
fn names_code_path(plan: &Plan, host: &dyn GuardHostFacts, path: &str) -> bool {
    let identity = host.path_identity(path);
    code_path_query(path, identity) || repository_path_query(plan, path, identity, code_component)
}

/// Whether `path` lies at or below the hook directory the call's repository
/// runs (`core.hooksPath`), as observed from its working directory.
fn in_hook_directory(host: &dyn GuardHostFacts, path: &str) -> bool {
    host.observed_hook_directory()
        .is_some_and(|hooks| lexically_contains(hooks, path, host.path_identity(path)))
}

/// Whether a subtree written at `directory` can reach the hooks or `config`
/// of the repository the call works in: `directory` is the top level of a
/// work tree the observed roots name, whose `.git` an entry of the subtree
/// may replace (an archive member `.git/hooks/pre-commit`). A directory
/// above the top level does not count: only an entry spelled with the
/// repository's own folder name could reach it, and copying a tree into
/// the home directory that holds a checkout is routine.
fn reaches_repository_top(host: &dyn GuardHostFacts, directory: &str) -> bool {
    let spellings = host.observed_path_spellings(&ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath {
            path: directory.to_owned(),
        },
    });
    host.observed_repository_tops().into_iter().any(|top| {
        std::iter::once(directory)
            .chain(spellings.iter().map(String::as_str))
            .any(|directory| {
                nah_proto::labels::lexical_path::same_path(
                    directory,
                    top,
                    host.path_identity(directory),
                )
            })
    })
}

/// A write whose whole destination is unknown (a download, an install step)
/// lands where its program puts it, which is mostly its working directory.
/// It may plant a hook when that directory is a Git directory or lies under
/// its hooks (`cd .git/hooks && curl -O "$URL"`) or under the configured
/// hook directory. Anywhere else it stays unjudged: blocking every
/// unresolved write would stop every install.
pub(super) fn unresolved_write_from_git_directory(
    plan: &Plan,
    host: &dyn GuardHostFacts,
    effect: &Effect,
) -> bool {
    if !matches!(effect.resource, ResourceExpr::Unresolved { .. }) {
        return false;
    }
    let Some(
        cwd @ ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        },
    ) = plan
        .execution_graph
        .nodes
        .get(effect.execution.0 as usize)
        .and_then(|node| node.cwd.as_ref())
    else {
        return false;
    };
    std::iter::once(path.clone())
        .chain(host.observed_path_spellings(cwd))
        .any(|directory| {
            names_code_path(plan, host, &directory)
                || names_code_path(plan, host, &format!("{directory}/hooks"))
                || in_hook_directory(host, &directory)
        })
}

/// Whether a destination Nah cannot read as one concrete path may still name
/// what Git runs code from. A computed directory or an unbounded glob can
/// select those paths. When only the rest of a path is computed, its known
/// prefix must reach or contain a Git directory or hooks. Exempt are a
/// wholly unresolved destination, which spells nothing
/// (a tool's download or install step); a resolved directory's entries
/// (`dir/*`, where a moved or extracted entry lands) or subtree (`dir/**`, or
/// a tool's environment such as `node_modules`), unless `dir` is a Git
/// directory or lies under one's hooks or the configured hook directory,
/// or the subtree reaches the call's repository (`reaches_repository_top`),
/// and some of its entries (`dir/run-*.log`, `entries_parent`) on the same
/// terms; a path under the home or temp directory, or a `mktemp` name
/// there, whose spelled rest provably avoids them; a name the same
/// execution created fresh, or a path below it (`at_or_below_fresh_name`);
/// and a shell descriptor
/// (`/dev/fd/<n>`), whose file its own redirect names. An archive's subtree
/// can still plant a new repository, bare or nested, with hooks of its own;
/// that is left to the rules on what downloads and archives bring in.
pub(super) fn may_name_code_path(
    plan: &Plan,
    host: &dyn GuardHostFacts,
    resource: &ResourceExpr,
    execution: Option<ExecutionNodeRef>,
) -> bool {
    match resource {
        ResourceExpr::Pattern {
            pattern: ResourcePattern::FsPath { glob, narrowing },
        } => {
            let subtree = glob.strip_suffix("/**");
            let root = subtree
                .or_else(|| glob.strip_suffix("/*"))
                .or_else(|| entries_parent(glob))
                .unwrap_or(glob);
            // A selection that leaves regular files out (`find . -type d`)
            // writes no hook or config file in the subtree.
            let writes_files =
                narrowing.kinds.is_empty() || narrowing.kinds.contains(&FsEntryKind::File);
            root.contains(GLOB_METACHARACTERS)
                || names_code_path(plan, host, root)
                || names_code_path(plan, host, &format!("{root}/hooks"))
                || in_hook_directory(host, root)
                || writes_files && subtree.is_some_and(|root| reaches_repository_top(host, root))
        }
        ResourceExpr::Union { alternatives } => alternatives
            .iter()
            .any(|alternative| may_name_code_path(plan, host, alternative, execution)),
        ResourceExpr::Join { parts } => {
            // Python path operations supply concrete segments. Python string
            // concatenation supplies literals, while shell words can also use
            // concrete paths for incomplete components.
            let concrete_parts_are_segments = execution.is_some_and(|execution| {
                matches!(&plan.execution_graph.nodes[execution.0 as usize].subject,
                    Subject::Source { language, .. } if language == "python")
            });
            if execution.is_some_and(|execution| {
                at_or_below_fresh_name(
                    plan,
                    parts,
                    execution,
                    host.platform(),
                    concrete_parts_are_segments,
                )
            }) {
                return false;
            }
            if let Some((prefix, can_extend_component)) =
                joined_write_prefix(parts, host.platform(), concrete_parts_are_segments)
            {
                let resource = ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path: prefix },
                };
                return host
                    .observed_path_spellings(&resource)
                    .iter()
                    .any(|prefix| {
                        joined_prefix_reaches_code(plan, host, prefix, can_extend_component)
                    });
            }
            // The home and temp directories, which the environment names,
            // are not a Git directory, and neither is the `tmp.*` directory
            // `mktemp` makes under the temp directory.
            let mut parts = parts.as_slice();
            let mut text = String::new();
            if let [
                ResourceExpr::Parameter { name } | ResourceExpr::Environment { name },
                rest @ ..,
            ] = parts
                && matches!(name.as_str(), "HOME" | "TMPDIR")
            {
                text.push_str("/environment-root");
                parts = rest;
                if name == "TMPDIR"
                    && let [
                        ResourceExpr::Concrete {
                            identity: ResourceIdentity::FsPath { path: separator },
                        },
                        ResourceExpr::Pattern {
                            pattern: ResourcePattern::FsPath { glob, .. },
                        },
                        rest @ ..,
                    ] = parts
                    && separator == "/"
                    && glob == "tmp.*"
                {
                    text.push_str("/tmp.mktemp");
                    parts = rest;
                }
            }
            let mut computed = false;
            let mut spelled = !text.is_empty();
            for part in parts {
                match part {
                    ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { path },
                    } => text.push_str(path),
                    ResourceExpr::Literal { value } => text.push_str(value),
                    _ => {
                        computed = true;
                        continue;
                    }
                }
                spelled = true;
            }
            // A join of computed parts alone spells nothing, and a computed
            // descriptor under `/dev/fd/` is a file its own redirect named.
            spelled
                && (computed && text != "/dev/fd/"
                    || names_code_path(plan, host, &text)
                    || in_hook_directory(host, &text))
        }
        _ => false,
    }
}

/// The folder whose entries a glob selects when its wildcards all lie in its
/// last component (`dir/run-*.log`): a subset of what `dir/*` selects, so
/// it is judged as `dir/*` is. A glob with a wildcard in a directory, or
/// with `**`, selects through folders nah has not observed and gets none.
fn entries_parent(glob: &str) -> Option<&str> {
    let (parent, name) = glob.rsplit_once('/')?;
    (!parent.is_empty()
        && !parent.contains(GLOB_METACHARACTERS)
        && !name.contains("**")
        && name.contains(GLOB_METACHARACTERS))
    .then_some(parent)
}

/// The characters that make a pattern component select more than its own
/// spelling.
const GLOB_METACHARACTERS: [char; 6] = ['*', '?', '[', '{', '(', '\\'];

/// Whether a joined path names what `execution` created under a fresh name
/// (`fresh_name`: `tempfile.mkdtemp`, `mkstemp`, `mktemp -d`), which no
/// earlier file, hook or link held, or an entry below it. Git runs hooks
/// and reads config only under names it fixes, which a generated name never
/// is. The joined path must be the create's own resource, or begin with it
/// and continue with spelled components that name no Git directory,
/// `hooks` or `config` and do not climb out (`..`). Nothing else the same
/// execution does may make the path lead elsewhere (`may_redirect`). A
/// fresh name stands for every name its spelling may take, so two
/// `mkdtemp` folders count as one.
fn at_or_below_fresh_name(
    plan: &Plan,
    parts: &[ResourceExpr],
    execution: ExecutionNodeRef,
    platform: Platform,
    concrete_parts_are_segments: bool,
) -> bool {
    let set =
        |effect: &Effect, name: &str| effect.attributes.get(name) == Some(&AttrValue::Bool(true));
    let Some((folder, entry)) = plan.effects.iter().find_map(|created| {
        if created.operation.as_str() != "filesystem.create"
            || created.execution != execution
            || !set(created, "fresh_name")
        {
            return None;
        }
        let folder = match &created.resource {
            ResourceExpr::Join { parts } => spelled(parts),
            resource => vec![resource.clone()],
        };
        match placement(parts, &folder, platform, concrete_parts_are_segments) {
            Placement::Below(entry) => Some((folder, entry)),
            Placement::Elsewhere | Placement::Unknown => None,
        }
    }) else {
        return false;
    };
    if entry.iter().any(|component| {
        component == ".."
            || component == "hooks"
            || component == "config"
            || component.ends_with(".git")
    }) {
        return false;
    }
    !plan.effects.iter().any(|effect| {
        effect.realm.is_host()
            && effect.execution == execution
            && may_redirect(
                effect,
                &entry,
                placement(
                    match &effect.resource {
                        ResourceExpr::Join { parts } => parts,
                        resource => std::slice::from_ref(resource),
                    },
                    &folder,
                    platform,
                    concrete_parts_are_segments,
                ),
            )
    })
}

/// Whether `effect` may make the entry spelled `entry` below a fresh name
/// lead somewhere else, given where its own resource lies (`placed`). A move
/// can carry a link anywhere, so any move counts. A symbolic link at or
/// above the entry redirects it, and a create the plan does not mark as a
/// folder may be a hard link (which reads as a plain create) at the entry
/// itself. A copy that does not write content of its own, such as
/// `shutil.copy` or a tree copy, may bring a link: one into a folder above
/// the entry, or a recursive one whose destination is unknown, counts. A
/// create or copy whose place below the fresh name is unknown counts.
fn may_redirect(effect: &Effect, entry: &[String], placed: Placement) -> bool {
    let set = |name: &str| effect.attributes.get(name) == Some(&AttrValue::Bool(true));
    let above = |placed: &[String], proper: bool| {
        entry.starts_with(placed) && (!proper || placed.len() < entry.len())
    };
    match effect.operation.as_str() {
        "filesystem.move" => true,
        "filesystem.create" if set("symlink") => match placed {
            Placement::Below(placed) => above(&placed, false),
            Placement::Elsewhere => false,
            Placement::Unknown => true,
        },
        "filesystem.create" if set("fresh_name") || set("parents") || set("directory") => false,
        "filesystem.create" => match placed {
            Placement::Below(placed) => placed == entry,
            Placement::Elsewhere => false,
            Placement::Unknown => true,
        },
        "filesystem.write"
            if set("recursive")
                || effect.attributes.contains_key("disclosure")
                    && !set("truncate")
                    && !set("written_from_subject") =>
        {
            match placed {
                Placement::Below(placed) => above(&placed, true),
                Placement::Elsewhere => false,
                Placement::Unknown => set("recursive"),
            }
        }
        _ => false,
    }
}

/// Where a joined resource lies relative to a fresh name's `folder` parts.
enum Placement {
    /// At the fresh name (no components) or below it, with the spelled,
    /// lowercased components below it.
    Below(Vec<String>),
    /// A path spelled in full, which cannot hold a generated name.
    Elsewhere,
    /// A computed path that may lie anywhere.
    Unknown,
}

fn placement(
    parts: &[ResourceExpr],
    folder: &[ResourceExpr],
    platform: Platform,
    concrete_parts_are_segments: bool,
) -> Placement {
    let parts = spelled(parts);
    let Some(rest) = parts.strip_prefix(folder) else {
        return if parts.iter().all(|part| {
            matches!(
                part,
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { .. }
                } | ResourceExpr::Literal { .. }
            )
        }) {
            Placement::Elsewhere
        } else {
            Placement::Unknown
        };
    };
    entry_components(rest, platform, concrete_parts_are_segments)
        .map_or(Placement::Unknown, Placement::Below)
}

/// The parts of a join without empty text, which an f-string puts around
/// its values and which spells nothing.
fn spelled(parts: &[ResourceExpr]) -> Vec<ResourceExpr> {
    parts
        .iter()
        .filter(|part| !matches!(part, ResourceExpr::Literal { value } if value.is_empty()))
        .cloned()
        .collect()
}

/// The lowercased components the parts after a fresh name spell below it,
/// or None when a part is computed or the text does not start a new
/// component (it would rename the fresh name itself).
fn entry_components(
    rest: &[ResourceExpr],
    platform: Platform,
    concrete_parts_are_segments: bool,
) -> Option<Vec<String>> {
    let separator = |c| c == '/' || platform == Platform::Windows && c == '\\';
    let mut text = String::new();
    for part in rest {
        match part {
            // A Python path segment is a component of its own.
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } if concrete_parts_are_segments => {
                text.push('/');
                text.push_str(path);
            }
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } => text.push_str(path),
            ResourceExpr::Literal { value } => text.push_str(value),
            _ => return None,
        }
    }
    if !text.is_empty() && !text.starts_with(separator) {
        return None;
    }
    Some(
        text.split(separator)
            .filter(|component| !component.is_empty() && *component != ".")
            .map(str::to_ascii_lowercase)
            .collect(),
    )
}

/// The fixed prefix before a computed name. A spelled separator or path
/// segment after the first computation leaves a directory computed.
fn joined_write_prefix(
    parts: &[ResourceExpr],
    platform: Platform,
    concrete_parts_are_segments: bool,
) -> Option<(String, bool)> {
    let separator = |c| c == '/' || platform == Platform::Windows && c == '\\';
    let first_computed = parts.iter().position(|part| {
        !matches!(
            part,
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { .. },
            } | ResourceExpr::Literal { .. }
        )
    })?;
    let (fixed, computed) = parts.split_at(first_computed);
    if computed.iter().any(|part| match part {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { .. },
        }
        | ResourceExpr::Join { .. }
        | ResourceExpr::Union { .. } => true,
        ResourceExpr::Literal { value } => value.contains(separator),
        ResourceExpr::Pattern {
            pattern: ResourcePattern::FsPath { glob, .. },
        } => glob.contains(separator),
        _ => false,
    }) {
        return None;
    }
    let can_extend_component = match fixed.last()? {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => !concrete_parts_are_segments && !path.ends_with(separator),
        ResourceExpr::Literal { value } => !value.ends_with(separator),
        _ => unreachable!("the prefix contains only fixed parts"),
    };
    let path_platform = if platform == Platform::Windows {
        PathPlatform::Windows
    } else {
        PathPlatform::Posix
    };
    let prefix = fold_fs_join(fixed, path_platform)?;
    // A single leading separator on Windows still depends on the active drive.
    let rooted = is_absolute_path(&prefix, path_platform)
        && (platform != Platform::Windows || !prefix.starts_with('/') || prefix.starts_with("//"));
    rooted.then_some((prefix, can_extend_component))
}

fn joined_prefix_reaches_code(
    plan: &Plan,
    host: &dyn GuardHostFacts,
    prefix: &str,
    can_extend_component: bool,
) -> bool {
    let platform = host.platform();
    if prefix == "/" || platform == Platform::Windows && prefix.as_bytes().get(1..) == Some(b":/") {
        return true;
    }
    let git_directory =
        |path| names_code_path(plan, host, &join_lexical_path(path, "hooks", platform));
    if names_code_path(plan, host, prefix)
        || git_directory(prefix)
        || in_hook_directory(host, prefix)
    {
        return true;
    }
    // A join can append text to the last component, as well as append a
    // component. Keep partial spellings of a Git directory or code path.
    let identity = host.path_identity(prefix);
    let folded_prefix = fold_path_spelling(prefix, identity);
    if can_extend_component
        && let Some((parent, name)) = folded_prefix.rsplit_once('/')
        && ("hooks".starts_with(name) || "config".starts_with(name))
        && git_directory(parent)
    {
        return true;
    }
    let could_contain = |path: &str| {
        lexically_contains(prefix, path, identity)
            || can_extend_component
                && fold_path_spelling(path, identity).starts_with(&folded_prefix)
    };
    host.observed_hook_directory().is_some_and(could_contain)
        || host
            .observed_repository_tops()
            .into_iter()
            .any(|top| could_contain(&join_lexical_path(top, ".git", platform)))
        || plan_git_directories(plan).any(could_contain)
}

/// Whether the part of a path after its Git directory, split at its first
/// separator, names what Git runs code from: the `hooks` directory or an
/// entry below it, or the `config` file itself.
fn code_component(component: Option<&str>, rest: Option<&str>) -> bool {
    component
        .is_some_and(|component| component == "hooks" || rest.is_none() && component == "config")
}

/// A path spelled with a `.git` (or `<name>.git`) directory, at any depth,
/// whose next components [`code_component`] accepts.
fn code_path_query(path: &str, identity: PathIdentity) -> bool {
    let path = fold_path_spelling(path, identity);
    let components = path.split('/').collect::<Vec<_>>();
    components.iter().enumerate().any(|(index, part)| {
        (*part == ".git" || part.ends_with(".git"))
            && code_component(
                components.get(index + 1).copied(),
                components.get(index + 2).copied(),
            )
    })
}
