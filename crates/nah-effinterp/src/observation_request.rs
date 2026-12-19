// Derives observation queries for effect plans.

use std::borrow::Cow;
use std::collections::BTreeMap;

use effinterp_proto::{AttrValue, Plan, ResourceExpr, ResourceIdentity};
use nah_proto::ctx::SchemaVersion;
use nah_proto::observation::{ObservationQuery, ObservationRequest, SymlinkTraversal};
use nah_proto::tool::CallSite;

pub(crate) const CWD_KEY: &str = "effinterp-cwd";
pub(crate) const ROOTS_KEY: &str = "effinterp-roots";
const SEARCH_PATH_KEY: &str = "effinterp-search-path";
const SEARCH_PATHEXT_KEY: &str = "effinterp-search-pathext";
const SEARCH_CURRENT_DIR_KEY: &str = "effinterp-search-current-directory";
/// Ends the key of the link-following listing asked beside a path's
/// no-follow one.
pub(crate) const FOLLOWED_KEY_SUFFIX: &str = "-followed";

/// The one source path a transfer states it copies unchanged, as of its
/// read. The source observer must still establish that it holds file bytes.
/// Directory-tree selections and transformations are not single-file copies.
pub(crate) fn copied_file_source(effect: &effinterp_proto::Effect) -> Option<&str> {
    match effect.attributes.get("copied_source") {
        Some(AttrValue::String(path)) => Some(path),
        _ => None,
    }
}

/// Request the stable host facts needed to annotate every effect in a plan.
pub fn plan_observation_request(plan: &Plan, call_site: &CallSite) -> ObservationRequest {
    // Each path's answer: whether it lists descendants, whether an effect
    // reads through the links below the path, whether a move names it, and
    // whether a recursive delete selects through wildcard directories below
    // it.
    let mut paths = BTreeMap::<String, (bool, bool, bool, bool)>::new();
    for effect in &plan.effects {
        if !effect.realm.is_host() || effect.operation.domain() != "filesystem" {
            continue;
        }
        let resources = finite_members(&effect.resource)
            .unwrap_or_else(|| std::slice::from_ref(&effect.resource));
        for resource in resources {
            let Some((path, _)) = observation_bound(resource) else {
                continue;
            };
            let path = path.as_ref();
            // Numeric descriptor names refer to this process's transient table,
            // not host paths whose initial state can be observed safely.
            if process_descriptor_path(path) {
                continue;
            }
            let recursive = effect.attributes.get("recursive") == Some(&AttrValue::Bool(true))
                || subtree_root(resource).is_some();
            // A glob selects entries of the directory that bounds it, a
            // producer's subtree is the entries it found, a move takes
            // everything under what it names, and a recursive read discloses
            // what it reaches, so the entries are what those selections are
            // made of. Without them the observed directory answers only for
            // itself. A recursive delete, write or mode change of a named
            // path is decided by the path alone, and walking a whole drive
            // for it would spend the decision's time budget on entries
            // nothing reads; a guard that comes to need such an effect's
            // contents must ask for them here.
            let inspect_descendants = recursive
                && (effect.operation.as_str() == "filesystem.read"
                    || subtree_root(resource).is_some())
                || matches!(resource, ResourceExpr::Pattern { .. })
                || effect.operation.as_str() == "filesystem.move";
            // A followed target is already known from the entry's answer; do not
            // synthesize or independently observe a canonical-target row.
            if !recursive
                && effect_path_observation(plan, effect).is_some_and(|(original, outcome)| {
                    original != path && !refused_by_limit(outcome)
                })
            {
                continue;
            }
            let entry = paths.entry(path.to_owned()).or_default();
            entry.0 |= inspect_descendants;
            entry.1 |= opens_through_links(plan, effect, resource);
            entry.2 |= effect.operation.as_str() == "filesystem.move";
            entry.3 |= deletes_through_wildcard_directories(effect, resource);
        }
    }
    // An executed path whose arguments would change nah's own state is
    // identified through its host observation (`annotate::executed_identity`).
    let mut identifies_path = false;
    for effect in &plan.effects {
        if let Some(members) = process_members(effect) {
            let mut selected = effect.clone();
            for member in members {
                selected.resource = member.clone();
                if let Some(Some(path)) = nah_control_executable(plan, &selected) {
                    paths.entry(path.to_owned()).or_default();
                    identifies_path = true;
                }
            }
        } else if let Some(Some(path)) = nah_control_executable(plan, effect) {
            paths.entry(path.to_owned()).or_default();
            identifies_path = true;
        }
    }
    // A copy puts Nah on such a path only when it lands, which takes an
    // existing directory to land in (`annotate::executed_identity::transfer_lands`).
    if identifies_path {
        for effect in &plan.effects {
            if effect.realm.is_host()
                && matches!(
                    effect.operation.as_str(),
                    "filesystem.write" | "filesystem.create"
                )
                && let ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } = &effect.resource
                && let Some(parent) = parent_directory(path)
            {
                paths.entry(parent.to_owned()).or_default();
            }
        }
    }
    for path in crate::bridge::fresh_copy::fresh_copy_observation_paths(plan) {
        paths.entry(path).or_default();
    }
    let mut queries = vec![
        ObservationQuery::Cwd {
            key: CWD_KEY.into(),
            requested: call_site.requested_cwd().clone(),
        },
        ObservationQuery::Roots {
            key: ROOTS_KEY.into(),
            cwd_key: CWD_KEY.into(),
        },
    ];
    queries.extend(search_path_env_queries(
        &plan.effects,
        &plan.boundaries,
        &plan.provenance,
        &plan.execution_graph.nodes,
        call_site,
    ));
    for (index, (requested, (inspect_descendants, follow_links, moved, wildcard_delete))) in
        paths.into_iter().enumerate()
    {
        let follows = inspect_descendants && follow_links;
        let key = format!("effinterp-path-{index:04}");
        // A move takes a link as a link, so a path any move names is listed
        // without following links, and a reader beside the move cannot
        // change what the move is shown to take. The effects that open what
        // the links lead to read a second listing of that path, which
        // follows them (`PlanView::observed_path_for`). A delete takes a
        // link as a link too, but the shell expands its wildcard directories
        // through the links they meet, so such a delete reads where they
        // lead from that second listing as well (`PlanView::followed_listing`).
        let listing_follows = follows && !moved;
        if !listing_follows && (follows || wildcard_delete) {
            queries.push(ObservationQuery::Path {
                key: format!("{key}{FOLLOWED_KEY_SUFFIX}"),
                requested: requested.clone(),
                cwd_key: CWD_KEY.into(),
                inspect_descendants,
                symlink_traversal: SymlinkTraversal::All,
                skip_ignored: false,
            });
        }
        queries.push(ObservationQuery::Path {
            key,
            requested,
            cwd_key: CWD_KEY.into(),
            inspect_descendants,
            // A read through links takes what they name, so the listing
            // below its root follows them too.
            symlink_traversal: if listing_follows {
                SymlinkTraversal::All
            } else {
                SymlinkTraversal::None
            },
            skip_ignored: false,
        });
    }
    for (index, effect) in plan.effects.iter().enumerate() {
        if let Some(search) = crate::bridge::grep_non_matching::content_grep_search(plan, effect)
            && let Some((path, _)) = observation_bound(&effect.resource)
            && let Some(query) = queries.iter().find(|query| {
                matches!(query,
                ObservationQuery::Path { requested, inspect_descendants: true, .. }
                    if requested == path.as_ref())
            })
        {
            if queries.iter().any(|other| {
                matches!(other,
                ObservationQuery::GrepNonMatching { path_key, search: previous, .. }
                    if path_key == query.key() && previous == &search)
            }) {
                continue;
            }
            queries.push(ObservationQuery::GrepNonMatching {
                key: format!("effinterp-grep-{index}"),
                path_key: query.key().to_owned(),
                search,
            });
        }
    }
    ObservationRequest::new(SchemaVersion::V1, "effinterp-v1", queries)
        .expect("effinterp observation query graph is valid")
}

/// Whether a recursive delete selects `resource` through a wildcard
/// directory component (`/tmp/a/*/T`, `/tmp/a/@(link)/T`), which the shell
/// expands through the directory links it meets: what the delete takes then
/// lies where those links lead. A wildcard is any opener the pattern bound
/// stops at (`nah_proto::action::pattern_bound`), extglob groups included.
/// A glob ending in a separator (`/tmp/a/*/`) counts as well: its last
/// component is a directory too (`follows_final_link`).
pub(crate) fn deletes_through_wildcard_directories(
    effect: &effinterp_proto::Effect,
    resource: &ResourceExpr,
) -> bool {
    effect.operation.as_str() == "filesystem.delete"
        && effect.attributes.get("recursive") == Some(&AttrValue::Bool(true))
        && matches!(resource, ResourceExpr::Pattern { .. })
        && (follows_final_link(resource)
            || observation_bound(resource).is_some_and(|(_, suffix)| {
                suffix.rsplit_once('/').is_some_and(|(directories, _)| {
                    nah_proto::action::pattern_bound(directories) != directories
                })
            }))
}

/// Whether a glob's last component is taken through the links it matches:
/// a glob that ends in a separator selects only directories and links to
/// them, which `effinterp_proto` keeps as exactly that narrowing once it
/// drops the separator, and `rm -r link/` takes the directory the link
/// leads to (macOS's `rm` removes it, GNU's empties it).
pub(crate) fn follows_final_link(resource: &ResourceExpr) -> bool {
    use effinterp_proto::FsEntryKind::{Directory, Symlink};
    subtree_root(resource).is_none()
        && selection_narrowing(resource)
            .is_some_and(|narrowing| narrowing.kinds == [Directory, Symlink])
}

/// Whether an effect opens what the links it meets lead to: its model says it
/// follows links, or, when the model says nothing, it is a content read that
/// does not recurse, which opens each entry it names. Keep this identical to
/// `reads_through_links` in effinterp-matcher's `evaluate/byte_flow/state_transitions.rs`
/// for filesystem reads.
pub(crate) fn reads_through_links(effect: &effinterp_proto::Effect) -> bool {
    match effect.attributes.get("follow_links") {
        Some(AttrValue::Bool(follows)) => *follows,
        _ => {
            effect.operation.as_str() == "filesystem.read"
                && effect.attributes.get("access_purpose")
                    == Some(&AttrValue::String("program_input".into()))
                && effect.attributes.get("recursive") != Some(&AttrValue::Bool(true))
        }
    }
}

/// Whether an effect opens what the links below `resource` lead to, so it
/// reads the listing that follows them. The read a move states for what it
/// moves takes a link as the move does.
pub(crate) fn opens_through_links(
    plan: &Plan,
    effect: &effinterp_proto::Effect,
    resource: &ResourceExpr,
) -> bool {
    reads_through_links(effect) && !stated_by_move(plan, effect)
        || writes_through_links(effect, resource)
}

/// Environment queries (`PATH`, and on Windows `PATHEXT` and
/// `NoDefaultCurrentDirectoryInExePath`) needed to resolve bare host commands
/// that lack a known path: nah-control launches, unmodeled bare commands, and
/// Windows cache-only lookups. A command delivered to another terminal runs on
/// that session's PATH, which this call's does not describe; the engine reads
/// the session's then-unknown PATH as an unresolvable search that would hide
/// what the delivered command runs.
pub(crate) fn search_path_env_queries(
    effects: &[effinterp_proto::Effect],
    boundaries: &[effinterp_proto::Boundary],
    provenance: &[effinterp_proto::ProvenanceNode],
    execution_nodes: &[effinterp_proto::ExecutionNode],
    call_site: &CallSite,
) -> Vec<ObservationQuery> {
    let delivers_to_terminal = effects.iter().any(|effect| {
        effect.attributes.get("delivery") == Some(&AttrValue::String("terminal".into()))
    });
    let windows = nah_proto::ctx::AbsolutePath::new(
        nah_proto::ctx::Platform::Windows,
        call_site.requested_cwd().as_str(),
    )
    .is_ok();
    let mut search_path = false;
    let mut search_extensions = false;
    for effect in effects {
        let bare = bare_host_command(effect);
        let cache_only = effect.attributes.get("cache_query_path") == Some(&AttrValue::Bool(true));
        // Keep ambient PATH requests scoped as on POSIX. A cache-only
        // lookup still needs Windows extension evidence for its own search.
        search_extensions |= windows && bare && cache_only;
        match nah_control_executable_from_parts(
            effects,
            boundaries,
            provenance,
            execution_nodes,
            effect,
        ) {
            Some(Some(_)) => {}
            Some(None) => search_path = true,
            None => search_path |= unmodeled_bare_command(boundaries, effect),
        }
    }
    let mut queries = Vec::new();
    if search_path && !delivers_to_terminal {
        queries.push(ObservationQuery::Env {
            key: SEARCH_PATH_KEY.into(),
            name: "PATH".into(),
        });
    }
    // A cache query keeps its PATH scoped to that launch, but its Windows
    // executable search still needs the actual extension order.
    if windows && (search_path || search_extensions) && !delivers_to_terminal {
        queries.push(ObservationQuery::Env {
            key: SEARCH_PATHEXT_KEY.into(),
            name: "PATHEXT".into(),
        });
        queries.push(ObservationQuery::Env {
            key: SEARCH_CURRENT_DIR_KEY.into(),
            name: "NoDefaultCurrentDirectoryInExePath".into(),
        });
    }
    queries
}

/// Whether a move states `effect` for what it moves: the same execution
/// states a `filesystem.move` of the same resource. A move's read is its copy
/// half and its delete the removal of what it moved away, so either takes a
/// link, and a directory's contents, as the move does.
pub(crate) fn stated_by_move(plan: &Plan, effect: &effinterp_proto::Effect) -> bool {
    stated_by_move_in_effects(&plan.effects, effect)
}

pub(crate) fn stated_by_move_in_effects(
    effects: &[effinterp_proto::Effect],
    effect: &effinterp_proto::Effect,
) -> bool {
    effects.iter().any(|moved| {
        moved.operation.as_str() == "filesystem.move"
            && moved.execution == effect.execution
            && moved.resource == effect.resource
    })
}

/// The parent directory a path's spelling names, under either separator;
/// the root for an entry directly below it. `None` for a path with no
/// separator. Nothing is resolved.
pub(crate) fn parent_directory(path: &str) -> Option<&str> {
    path.rfind(['/', '\\'])
        .map(|separator| &path[..separator.max(1)])
}

/// Whether an effect changes what the links its glob matches lead to. A
/// write opens the file each matched name points at, and a stated permission
/// or ownership change (`chmod 000 keys*`) is applied to it, as either is
/// for the named link, unless its model says it leaves links unfollowed.
pub(crate) fn writes_through_links(
    effect: &effinterp_proto::Effect,
    resource: &ResourceExpr,
) -> bool {
    (effect.operation.as_str() == "filesystem.write"
        || crate::annotate::access_control_change(effect))
        && matches!(resource, ResourceExpr::Pattern { .. })
        && effect.attributes.get("follow_links") != Some(&AttrValue::Bool(false))
}

/// The executed path of a host launch whose literal arguments are a nah
/// control command (`annotate::process_protection::nah_control`), `Some(None)` when the engine
/// names no path for it.
fn nah_control_executable<'a>(
    plan: &Plan,
    effect: &'a effinterp_proto::Effect,
) -> Option<Option<&'a str>> {
    nah_control_executable_from_parts(
        &plan.effects,
        &plan.boundaries,
        &plan.provenance,
        &plan.execution_graph.nodes,
        effect,
    )
}

fn nah_control_executable_from_parts<'a>(
    effects: &[effinterp_proto::Effect],
    boundaries: &[effinterp_proto::Boundary],
    provenance: &[effinterp_proto::ProvenanceNode],
    execution_nodes: &[effinterp_proto::ExecutionNode],
    effect: &'a effinterp_proto::Effect,
) -> Option<Option<&'a str>> {
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::Process { path, argv, .. },
    } = &effect.resource
    else {
        return None;
    };
    let argv = if argv.is_empty() {
        execution_nodes
            .get(effect.execution.0 as usize)
            .map(|node| node.argv.as_slice())
            .unwrap_or_default()
    } else {
        argv
    };
    (effect.realm.is_host()
        && effect.operation.as_str() == "process.exec"
        && argv
            .iter()
            .all(|argument| matches!(argument, ResourceExpr::Literal { .. }))
        && crate::annotate::process_protection::nah_control_from_parts(
            effects, boundaries, provenance, effect, argv,
        )
        .is_some())
    .then_some(path.as_deref())
}

/// Whether an effect launches a host executable whose path the engine has not found.
fn bare_host_command(effect: &effinterp_proto::Effect) -> bool {
    effect.realm.is_host()
        && effect.operation.as_str() == "process.exec"
        && matches!(&effect.resource, ResourceExpr::Concrete {
            identity: ResourceIdentity::Process { executable, path: None, .. },
        } if !executable.contains(['/', '\\']))
}

/// Whether an effect launches a bare command name no model describes. The
/// engine finds the file such a name runs by searching PATH, and analyzes a
/// script found there as it would `./script`; without PATH the name stays
/// unmodeled.
/// Reads only the launch's own boundary, to ask for the evidence a danger check needs.
fn unmodeled_bare_command(
    boundaries: &[effinterp_proto::Boundary],
    effect: &effinterp_proto::Effect,
) -> bool {
    bare_host_command(effect)
        && effect.attributes.get("cache_query_path") != Some(&AttrValue::Bool(true))
        && boundaries.iter().any(|boundary| {
            boundary.reason == effinterp_proto::BoundaryReason::UNMODELED_COMMAND
                && boundary
                    .provenance
                    .iter()
                    .any(|node| effect.provenance.contains(node))
        })
}

fn process_descriptor_path(path: &str) -> bool {
    path.strip_prefix("/dev/fd/")
        .or_else(|| path.strip_prefix("/proc/self/fd/"))
        .is_some_and(|descriptor| {
            !descriptor.is_empty() && descriptor.bytes().all(|byte| byte.is_ascii_digit())
        })
}

/// The observed path that bounds a resource's selection, and the glob text
/// that follows it. A pattern's bound is the directory holding its first
/// wildcard component, with the escapes of the filesystem glob grammar
/// decoded, so `/w/proj\[1]/**/*` is bounded by `/w/proj[1]` and followed by
/// `/**/*`, and `/w/source/serv*` by `/w/source`, followed by `/serv*`.
pub(crate) fn observation_bound(resource: &ResourceExpr) -> Option<(Cow<'_, str>, &str)> {
    match resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => Some((Cow::Borrowed(path), "")),
        ResourceExpr::Pattern {
            pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. },
        } => pattern_observation_bound(glob),
        _ => subtree_root(resource).map(|root| (Cow::Borrowed(root), "")),
    }
}

fn pattern_observation_bound(glob: &str) -> Option<(Cow<'_, str>, &str)> {
    // Each literal character before the first unescaped wildcard, where
    // `nah_proto::action::pattern_bound` stops, with its end in `glob`.
    let bytes = glob.as_bytes();
    let mut literal = Vec::<(char, usize)>::new();
    let mut wildcard = false;
    let mut chars = glob.char_indices();
    while let Some((index, character)) = chars.next() {
        if matches!(character, '*' | '?' | '[' | '{')
            || matches!(character, '@' | '+' | '!') && bytes.get(index + 1) == Some(&b'(')
        {
            wildcard = true;
            break;
        }
        if character == '\\' {
            let Some((escaped, next)) = chars.next() else {
                break;
            };
            literal.push((next, escaped + next.len_utf8()));
            continue;
        }
        literal.push((character, index + character.len_utf8()));
    }
    let spelled = |literal: &[(char, usize)]| literal.iter().map(|(c, _)| *c).collect::<String>();
    let mut kept = literal.len();
    // A wildcard that starts inside a component (`source/serv*`, `HOME/.*`)
    // selects among the entries of the directory holding that component. The
    // literal start of the name belongs to the selection, not to the observed
    // directory identity: keep it in the pattern suffix.
    if wildcard
        && let Some(separator) = literal.iter().rposition(|(character, _)| *character == '/')
    {
        kept = (separator + 1).max(1);
    }
    // Observe the directory that bounds the selection, not a trailing
    // separator introduced by the pattern (for example, HOME/*). A root, `/`
    // or a drive's `C:/`, keeps its separator.
    let bound = spelled(&literal[..kept]);
    let drive_root =
        bound.len() == 3 && bound.as_bytes()[0].is_ascii_alphabetic() && &bound[1..] == ":/";
    if bound != "/" && !drive_root {
        while kept > 0 && literal[kept - 1].0 == '/' {
            kept -= 1;
        }
    }
    let end = literal[..kept].last()?.1;
    let bound = spelled(&literal[..kept]);
    let bound = if glob[..end] == bound {
        Cow::Borrowed(&glob[..end])
    } else {
        Cow::Owned(bound)
    };
    Some((bound, &glob[end..]))
}

/// A finite filesystem selection retains each path or pattern alternative.
/// A subtree selects its root and descendants together.
pub(crate) fn finite_members(resource: &ResourceExpr) -> Option<&[ResourceExpr]> {
    let ResourceExpr::Union { alternatives } = resource else {
        return None;
    };
    (!alternatives.is_empty()
        && subtree_root(resource).is_none()
        && alternatives.iter().all(|member| {
            matches!(
                member,
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { .. }
                } | ResourceExpr::Pattern {
                    pattern: effinterp_proto::ResourcePattern::FsPath { .. }
                }
            )
        }))
    .then_some(alternatives)
}

/// Executable identities an explicit launch can select through created links.
pub(crate) fn process_members(effect: &effinterp_proto::Effect) -> Option<&[ResourceExpr]> {
    if effect.operation.as_str() != "process.exec" || !effect.realm.is_host() {
        return None;
    }
    let ResourceExpr::Union { alternatives } = &effect.resource else {
        return None;
    };
    alternatives
        .iter()
        .all(|member| {
            matches!(
                member,
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::Process { path: Some(_), .. },
                }
            )
        })
        .then_some(alternatives)
}

/// What a filesystem selection's producer says it leaves out: the narrowing of
/// a pattern, or of the descendants of a root-wide selection.
pub(crate) fn selection_narrowing(
    resource: &ResourceExpr,
) -> Option<&effinterp_proto::FsNarrowing> {
    match resource {
        ResourceExpr::Pattern {
            pattern: effinterp_proto::ResourcePattern::FsPath { narrowing, .. },
        } => Some(narrowing),
        ResourceExpr::Union { alternatives } if subtree_root(resource).is_some() => {
            alternatives.iter().find_map(selection_narrowing)
        }
        _ => None,
    }
}

/// The glob a subset chosen by the names it spells is read as, or `None` for
/// any other selection. Such a subset reaches what lies under those names
/// and is not every entry below its bound: read by its literal prefix,
/// `HOME/**/node_modules/**` would take the home and every protected path in
/// it. The names are read directly below the bound, `HOME/**/.ssh/**` as
/// `HOME/.ssh/**`, where the protected paths a path test spells from the
/// start path lie.
pub(crate) fn named_subset_reading(resource: &ResourceExpr, glob: &str) -> Option<String> {
    selection_narrowing(resource)
        .is_some_and(|narrowing| narrowing.subset == effinterp_proto::FsSubset::Named)
        .then(|| glob.replace("/**/", "/"))
}

/// Whether an effect removes only the entries it is passed: a removal that
/// does not recurse (`rm`, `unlink`, `rmdir`) cannot take a directory that
/// holds any entry, so a directory's contents stay where they are. The
/// removal a move states for what it moved away carries them with it.
pub(crate) fn removes_entries_only(plan: &Plan, effect: &effinterp_proto::Effect) -> bool {
    removes_entries_only_in_effects(&plan.effects, effect)
}

fn removes_entries_only_in_effects(
    effects: &[effinterp_proto::Effect],
    effect: &effinterp_proto::Effect,
) -> bool {
    effect.operation.as_str() == "filesystem.delete"
        && effect.attributes.get("recursive") != Some(&AttrValue::Bool(true))
        && !stated_by_move_in_effects(effects, effect)
}

/// Whether an effect on a root-wide selection takes the root's whole tree.
/// A removal of only the entries it is passed, or a write, which changes
/// only a regular file's contents, takes none of the tree's files when its
/// selection leaves regular files out (`find . -type d -exec rm -f {} +`,
/// `find . -type d -exec truncate -s 0 {} +`).
pub(crate) fn subtree_reached_whole(plan: &Plan, effect: &effinterp_proto::Effect) -> bool {
    subtree_reached_whole_in_effects(&plan.effects, effect)
}

pub(crate) fn subtree_reached_whole_in_effects(
    effects: &[effinterp_proto::Effect],
    effect: &effinterp_proto::Effect,
) -> bool {
    subtree_root(&effect.resource).is_some()
        && !((removes_entries_only_in_effects(effects, effect)
            || effect.operation.as_str() == "filesystem.write")
            && selection_narrowing(&effect.resource).is_some_and(|narrowing| {
                !narrowing.kinds.is_empty()
                    && !narrowing
                        .kinds
                        .contains(&effinterp_proto::FsEntryKind::File)
            }))
}

/// Preserve the exact set of a root and any descendant without treating an
/// arbitrary union as one path. The root remains a selection bound. A producer
/// may narrow the descendants (`find DIR -type d`): the selection still works
/// through the whole tree, so it stays a subtree, and `selection_narrowing`
/// says what it leaves out.
pub(crate) fn subtree_root(resource: &ResourceExpr) -> Option<&str> {
    let ResourceExpr::Union { alternatives } = resource else {
        return None;
    };
    let [first, second] = alternatives.as_slice() else {
        return None;
    };
    let (path, glob) = match (first, second) {
        (
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            },
            ResourceExpr::Pattern {
                pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. },
            },
        )
        | (
            ResourceExpr::Pattern {
                pattern: effinterp_proto::ResourcePattern::FsPath { glob, .. },
            },
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            },
        ) => (path, glob),
        _ => return None,
    };
    if !path.starts_with('/') {
        return None;
    }
    let mut expected = String::new();
    for character in path.trim_end_matches('/').chars() {
        if matches!(character, '*' | '?' | '[' | ']' | '\\') {
            expected.push('\\');
        }
        expected.push(character);
    }
    expected.push_str("/**");
    (glob == &expected).then_some(path)
}

/// The original spelling stays attached to the effect even after the engine
/// has replaced its resource with a followed identity.
pub(crate) fn effect_path_observation<'a>(
    plan: &'a Plan,
    effect: &effinterp_proto::Effect,
) -> Option<(&'a str, &'a effinterp_proto::ObservationOutcome)> {
    effect.provenance.iter().rev().find_map(|reference| {
        match &plan.provenance.get(reference.0 as usize)?.kind {
            effinterp_proto::ProvenanceKind::HostObservation {
                query: effinterp_proto::ObservationQuery::Path { path },
                outcome,
            } => Some((path.as_str(), outcome)),
            _ => None,
        }
    })
}

/// Whether the engine's question went unasked for want of budget. Such an
/// outcome records no answer and no conclusion, so the bridge observes the
/// path itself, as it does for an effect the engine never asked about.
pub(crate) fn refused_by_limit(outcome: &effinterp_proto::ObservationOutcome) -> bool {
    matches!(
        outcome,
        effinterp_proto::ObservationOutcome::Refused(
            effinterp_proto::ObservationRefusal::Limit { .. }
        )
    )
}

pub(crate) fn recorded_path(
    fact: &effinterp_proto::PathFact,
    platform: nah_proto::ctx::Platform,
) -> Option<nah_proto::observation::PathObservation> {
    use nah_proto::ctx::AbsolutePath;
    use nah_proto::observation::{PathKind, PathObservation};
    let kind = |kind| match kind {
        effinterp_proto::PathKind::Missing => PathKind::Missing,
        effinterp_proto::PathKind::File => PathKind::File,
        effinterp_proto::PathKind::Directory => PathKind::Directory,
        effinterp_proto::PathKind::Symlink => PathKind::Symlink,
        effinterp_proto::PathKind::Fifo => PathKind::Fifo,
        effinterp_proto::PathKind::Other => PathKind::Other,
    };
    let target = fact.followed.known();
    let mut value = PathObservation::new(
        AbsolutePath::new(platform, &fact.entry).ok()?,
        target
            .map(|target| AbsolutePath::new(platform, &target.path))
            .transpose()
            .ok()?,
        kind(fact.kind),
    )
    .with_folds_case(fact.folds_case);
    if let Some(target_kind) = target.and_then(|target| target.kind.known())
        && fact.kind == effinterp_proto::PathKind::Symlink
    {
        value = value.with_target_kind(kind(*target_kind));
    }
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The first unobserved plan on Windows must ask for both the path and
    // its extension order: otherwise native search never gets to run.
    #[test]
    fn windows_bare_launch_requests_path_and_pathext() {
        let site = CallSite::new(nah_proto::ctx::Platform::Windows, r"C:\Work").unwrap();
        let mut plan = effinterp_engine::Engine::new()
            .analyze(&effinterp_proto::Subject::Source {
                language: "powershell".into(),
                dialect: None,
                source: "DemoTool".into(),
                cwd: Some(site.requested_cwd().as_str().into()),
                context: effinterp_proto::HostContext {
                    os_dialect: effinterp_proto::OsDialect::Windows,
                    ..Default::default()
                },
            })
            .unwrap();
        let request = plan_observation_request(&plan, &site);
        let names = request
            .queries()
            .iter()
            .filter_map(|query| match query {
                ObservationQuery::Env { name, .. } => Some(name.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert!(names.contains(&"PATH"));
        assert!(names.contains(&"PATHEXT"));
        for effect in plan
            .effects
            .iter_mut()
            .filter(|effect| bare_host_command(effect))
        {
            effect
                .attributes
                .insert("cache_query_path".into(), AttrValue::Bool(true));
        }
        let scoped = plan_observation_request(&plan, &site);
        assert!(
            scoped.queries().iter().any(
                |query| matches!(query, ObservationQuery::Env { name, .. } if name == "PATHEXT")
            )
        );
        assert!(
            !scoped
                .queries()
                .iter()
                .any(|query| matches!(query, ObservationQuery::Env { name, .. } if name == "PATH"))
        );
    }

    #[test]
    fn windows_modeled_calls_do_not_request_ambient_path() {
        let site = CallSite::new(nah_proto::ctx::Platform::Windows, r"C:\Work").unwrap();
        let context = effinterp_proto::HostContext {
            os_dialect: effinterp_proto::OsDialect::Windows,
            ..Default::default()
        };
        let cwd = Some(site.requested_cwd().as_str().to_owned());
        for subject in [
            effinterp_proto::Subject::Source {
                language: "powershell".into(),
                dialect: None,
                source: "git status".into(),
                cwd: cwd.clone(),
                context: context.clone(),
            },
            effinterp_proto::Subject::Shell {
                source: "ls; cat README.md".into(),
                cwd,
                context,
            },
        ] {
            let plan = effinterp_engine::Engine::new().analyze(&subject).unwrap();
            let request = plan_observation_request(&plan, &site);
            assert!(!request.queries().iter().any(|query| matches!(query, ObservationQuery::Env { name, .. } if name == "PATH" || name == "PATHEXT")), "{subject:?}");
        }
    }

    #[test]
    fn only_complete_root_and_descendant_unions_share_an_observation() {
        let root = ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath {
                path: "/tmp/build[1]".into(),
            },
        };
        for (glob, expected) in [
            (r"/tmp/build\[1\]/**", Some("/tmp/build[1]")),
            ("/tmp/build[1]/**", None),
            (r"/tmp/build\[1\]/*", None),
            ("/other/**", None),
        ] {
            let pattern = ResourceExpr::Pattern {
                pattern: effinterp_proto::ResourcePattern::FsPath {
                    glob: glob.into(),
                    narrowing: Default::default(),
                },
            };
            for alternatives in [
                vec![root.clone(), pattern.clone()],
                vec![pattern, root.clone()],
            ] {
                assert_eq!(
                    subtree_root(&ResourceExpr::Union { alternatives }),
                    expected
                );
            }
        }
        // A producer that narrows the descendants still works through the tree.
        let narrowed = ResourceExpr::Union {
            alternatives: vec![
                root.clone(),
                ResourceExpr::Pattern {
                    pattern: effinterp_proto::ResourcePattern::FsPath {
                        glob: r"/tmp/build\[1\]/**".into(),
                        narrowing: effinterp_proto::FsNarrowing {
                            kinds: vec![effinterp_proto::FsEntryKind::Directory],
                            ..Default::default()
                        },
                    },
                },
            ],
        };
        assert_eq!(subtree_root(&narrowed), Some("/tmp/build[1]"));
        assert_eq!(
            selection_narrowing(&narrowed).map(|narrowing| narrowing.kinds.as_slice()),
            Some([effinterp_proto::FsEntryKind::Directory].as_slice())
        );
        assert_eq!(
            subtree_root(&ResourceExpr::Union {
                alternatives: vec![root.clone(), root]
            }),
            None
        );
    }
}
