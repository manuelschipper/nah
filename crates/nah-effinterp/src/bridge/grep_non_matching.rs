//! Whether an ordinary recursive search discloses no environment file: it
//! prints only names, or observed credential bytes prove that grep matches
//! none of them.

use effinterp_proto::{
    AttrValue, Effect, ExecutionAssurance, ExecutionEdgeKind, ExecutionNode, Plan, ResourceExpr,
    ResourceIdentity, ResourcePattern,
};
use nah_proto::grep_search::{GrepExtent, GrepSearch, GrepSyntax};
use nah_proto::observation::{Observation, ObservationQuery, ObservationValue, Observed};

pub(super) const OPTIONS_VARIABLE: &str = "GREP_OPTIONS";
/// This is guard evidence, not a value the engine needs to plan with.
pub(super) const OPTIONS_KEY: &str = "effinterp-grep-options";
pub(super) const POSIX_VARIABLE: &str = "POSIXLY_CORRECT";
pub(super) const POSIX_KEY: &str = "effinterp-grep-posix";

/// Find supplies the filenames after the search pattern, so the only
/// additional options this spelling can receive come from its environment.
pub(super) fn find_filename_grep<'a>(plan: &'a Plan, read: &Effect) -> Option<&'a ExecutionNode> {
    if !read.realm.is_host()
        || read.operation.as_str() != "filesystem.read"
        || read.attributes.get("output_mode") != Some(&AttrValue::String("filenames".into()))
        || !matches!(
            read.resource,
            ResourceExpr::Pattern {
                pattern: ResourcePattern::FsPath { .. }
            }
        )
    {
        return None;
    }
    let graph = &plan.execution_graph;
    let execution = graph.nodes.get(read.execution.0 as usize)?;
    (matches!(execution.argv.as_slice(), [
        ResourceExpr::Literal { value: program },
        ResourceExpr::Literal { value: mode },
        ResourceExpr::Literal { value: query },
        selection,
    ] if program == "grep" && mode == "-l" && !query.starts_with('-') && selection == &read.resource)
        && graph.edges.iter().any(|edge| {
            edge.kind == ExecutionEdgeKind::ToolModel
                && edge.to == read.execution
                && plan.effects.iter().any(|parent| {
                    parent.execution == edge.from
                        && parent.realm.is_host()
                        && parent.operation.as_str() == "process.exec"
                        && matches!(&parent.resource, ResourceExpr::Concrete {
                            identity: ResourceIdentity::Process { executable, .. },
                        } if executable == "find")
                })
        }))
    .then_some(execution)
}

pub(super) fn options_known_empty(node: &ExecutionNode, observation: &Observation) -> bool {
    match node.environment.get(OPTIONS_VARIABLE) {
        Some(None) => true,
        Some(Some(ResourceExpr::Literal { value })) => value.is_empty(),
        Some(_) => false,
        None => super::recursive_read_filters::observed_unset(observation, OPTIONS_VARIABLE),
    }
}

/// The search a host `grep` that prints matched content states, when the
/// engine resolved its exact literal argv and its options keep the answer in
/// the searched files' bytes (`grep_search`). The observation asks for the
/// files that do not match exactly this search.
pub(crate) fn content_grep_search(plan: &Plan, effect: &Effect) -> Option<GrepSearch> {
    if !effect.realm.is_host()
        || effect.operation.as_str() != "filesystem.read"
        || effect.attributes.get("output_mode") != Some(&AttrValue::String("content".into()))
    {
        return None;
    }
    let node = plan
        .execution_graph
        .nodes
        .get(effect.execution.0 as usize)?;
    if node.assurance != ExecutionAssurance::Exact {
        return None;
    }
    let (search, recursive) = parse_grep_search(&literal_argv(node)?)?;
    recursive.then_some(search)
}

/// Whether `execution` is a `grep` of its standard input that prints none of
/// `lines`: names a listing piped into it, as in `find DIR | grep jsonl`.
/// An option or pattern this does not read drops nothing.
pub(super) fn stdin_grep_drops(
    plan: &Plan,
    execution: effinterp_proto::ExecutionNodeRef,
    lines: &[String],
) -> bool {
    let Some(node) = plan.execution_graph.nodes.get(execution.0 as usize) else {
        return false;
    };
    if node.assurance != ExecutionAssurance::Exact
        || !matches!(node.environment.get(OPTIONS_VARIABLE), None | Some(None))
    {
        return false;
    }
    literal_argv(node)
        .and_then(|argv| parse_grep_search(&argv))
        .is_some_and(|(search, recursive)| {
            !recursive
                && lines
                    .iter()
                    .all(|line| search.matches(line.as_bytes()) == Some(false))
        })
}

fn literal_argv(node: &ExecutionNode) -> Option<Vec<&str>> {
    node.argv
        .iter()
        .map(|word| match word {
            ResourceExpr::Literal { value } => Some(value.as_str()),
            _ => None,
        })
        .collect()
}

/// Whether the grep at `index` matches no environment file it reads: its
/// program is the trusted grep, its environment cannot add options, and every
/// environment file the listing below its target directory names is skipped
/// by its filters, out of its reach, or observed not to match its search,
/// while nothing else in the invocation can change those bytes first. A
/// listing that stopped early names fewer files; one it did not reach carries
/// no label to exempt.
/// Excuse check: any filesystem, Git or process gap defeats it.
pub(super) fn grep_matches_no_environment_file(
    view: &crate::plan_view::PlanView<'_>,
    observation: &Observation,
    index: usize,
    labels: Option<&nah_proto::effects::ResourceLabels>,
) -> bool {
    let plan = view.plan();
    let effect = &plan.effects[index];
    let Some(search) = content_grep_search(plan, effect) else {
        return false;
    };
    if super::model_identity::model_identity_unestablished(
        plan,
        effect,
        view.authority().platform(),
    ) {
        return false;
    }
    // BSD grep and older GNU grep prepend these options to argv. A literal
    // command can otherwise become an inverted search without stating `-v`.
    let node = &plan.execution_graph.nodes[effect.execution.0 as usize];
    if !options_known_empty(node, observation) {
        return false;
    }
    // GNU's POSIX mode stops option permutation: a trailing `-F` or `-e`
    // can be a filename instead of changing the selected pattern.
    let posix_unset = match node.environment.get(POSIX_VARIABLE) {
        Some(None) => true,
        Some(_) => false,
        None => observation.facts().iter().any(|fact| {
            matches!((fact.query(), fact.value()),
            (ObservationQuery::Env { name, .. }, ObservationValue::Env {
                observed: Observed::Ok { value: nah_proto::observation::EnvObservation::Unset }
            }) if name == POSIX_VARIABLE)
        }),
    };
    if !posix_unset {
        return false;
    }
    // The observed bytes do not answer for a file or link this invocation
    // could replace. Unknown programs can replace them too. A program that
    // runs code (`sed s/x/y/` after the grep) states what that code changes
    // as effects of their own or leaves it behind a boundary, so starting it
    // changes nothing by itself. A host write to /dev/null discards bytes
    // without changing any file in the selection, and so does one to a file
    // or a missing path the host shows that no environment file's name or
    // link reaches (`grep -rn TODO . > todo.txt`). An environment file with a
    // second hard link is never read for the proof, so no write through such
    // a link changes bytes it rests on.
    let platform = view.authority().platform();
    if plan
        .effects
        .iter()
        .any(|effect| match effect.operation.as_str() {
            "filesystem.read" | "process.exec" | "process.code_execution" | "environment.read" => {
                false
            }
            _ => {
                !super::writes_null_device(effect)
                    && !writes_beside_environment_files(view, effect, platform)
            }
        })
        || plan.boundaries.iter().any(|boundary| {
            boundary
                .domains
                .iter()
                .any(|domain| matches!(domain.0.as_str(), "filesystem" | "process" | "git"))
        })
    {
        return false;
    }
    let Some((bound, _)) = crate::observation_request::observation_bound(&effect.resource) else {
        return false;
    };
    let Some((root, non_matching)) =
        observation
            .facts()
            .iter()
            .find_map(|fact| match (fact.query(), fact.value()) {
                (
                    ObservationQuery::GrepNonMatching {
                        path_key,
                        search: observed_search,
                        ..
                    },
                    ObservationValue::GrepNonMatching { paths },
                ) if observed_search == &search => {
                    observation.facts().iter().find_map(|path_fact| {
                        match (path_fact.query(), path_fact.value()) {
                            (
                                ObservationQuery::Path { requested, .. },
                                ObservationValue::Path {
                                    observed: Observed::Ok { value },
                                },
                            ) if path_fact.query().key() == path_key
                                && requested == bound.as_ref() =>
                            {
                                Some((value, paths))
                            }
                            _ => None,
                        }
                    })
                }
                _ => None,
            })
    else {
        return false;
    };
    if root.target_kind().unwrap_or(root.kind()) != nah_proto::observation::PathKind::Directory {
        return false;
    }
    let content = super::observed_labels::file_content_labels(observation);
    let secret =
        |path: &nah_proto::ctx::AbsolutePath| match content.and_then(|labels| labels.get(path)) {
            Some(label) => *label == nah_proto::labels::Sensitivity::EnvironmentSecret,
            None => nah_proto::labels::sensitivity::environment_file(path.as_str(), platform),
        };
    if secret(root.resolved()) || root.realpath().is_some_and(secret) {
        return false;
    }
    let Some(snapshot) = root.descendants() else {
        return false;
    };
    let skipped =
        super::recursive_read_filters::skipped_by_search_filters(effect, root, snapshot.paths());
    nah_proto::grep_search::environment_paths(snapshot, view.authority().platform())
        .iter()
        .filter(|path| {
            secret(path)
                || crate::annotate::listed_selection::followed_through_links(
                    snapshot.links(),
                    path.as_str(),
                )
                .and_then(|path| nah_proto::ctx::AbsolutePath::new(platform, path).ok())
                .is_some_and(|path| secret(&path))
        })
        .all(|path| {
            skipped.contains(path)
                || super::recursive_read_filters::skipped_by_excluded_names(effect, root, path)
                || labels.is_some_and(|labels| {
                    labels.reach.iter().any(|entry| {
                        entry.identity == **path && entry.reach == nah_proto::effects::Reach::No
                    })
                })
                || non_matching.contains(path)
        })
}

/// A host write whose concrete target the host shows as a regular file or a
/// missing path, named as no environment file is, so that it cannot change
/// or create one.
fn writes_beside_environment_files(
    view: &crate::plan_view::PlanView<'_>,
    effect: &Effect,
    platform: nah_proto::ctx::Platform,
) -> bool {
    use nah_proto::observation::PathKind;
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path },
    } = &effect.resource
    else {
        return false;
    };
    effect.operation.as_str() == "filesystem.write"
        && effect.realm.is_host()
        && !nah_proto::grep_search::environment_candidate(path, platform)
        && view.observed_path(path).is_some_and(|observed| {
            matches!(observed.kind(), PathKind::File | PathKind::Missing)
                && !nah_proto::grep_search::environment_candidate(
                    observed.resolved().as_str(),
                    platform,
                )
        })
}

/// Reject options that change matching, take patterns from a file, or
/// answer an agent's chosen question silently through output or exit code.
/// `-o` prints only the matched part of a line that matches anyway; `-w` and
/// `-x` narrow what a match must span. The flag says whether the search is
/// recursive.
fn parse_grep_search(argv: &[&str]) -> Option<(GrepSearch, bool)> {
    let program = *argv.first()?;
    // A relative slash path does not establish that its program is grep.
    // Absolute paths also need the trusted executable check in
    // `grep_matches_no_environment_file`.
    if program != "grep" && (!program.starts_with('/') || program.rsplit('/').next()? != "grep") {
        return None;
    }
    let mut patterns = Vec::new();
    // The last of `-F`, `-G` and `-E` decides.
    let mut syntax = GrepSyntax::Basic;
    let (mut ignore_case, mut recursive) = (false, false);
    let (mut word_match, mut line_match) = (false, false);
    let (mut explicit, mut options, mut positional) = (false, true, None);
    let mut words = argv[1..].iter().copied();
    while let Some(word) = words.next() {
        if options && word == "--" {
            options = false;
        } else if options && word.starts_with("--") {
            match word {
                "--recursive" | "--dereference-recursive" => recursive = true,
                "--fixed-strings" => syntax = GrepSyntax::Fixed,
                "--basic-regexp" => syntax = GrepSyntax::Basic,
                "--extended-regexp" => syntax = GrepSyntax::Extended,
                "--ignore-case" => ignore_case = true,
                "--regexp" => {
                    explicit = true;
                    patterns.push(words.next()?.to_owned());
                }
                "--line-number" | "--with-filename" | "--no-filename" | "--no-messages"
                | "--text" | "--only-matching" => {}
                "--word-regexp" => word_match = true,
                "--line-regexp" => line_match = true,
                _ if word.starts_with("--regexp=") => {
                    explicit = true;
                    patterns.push(word[9..].to_owned());
                }
                _ if ["--include=", "--exclude=", "--exclude-dir="]
                    .iter()
                    .any(|prefix| word.starts_with(prefix)) => {}
                "--include" | "--exclude" | "--exclude-dir" => {
                    words.next()?;
                }
                _ => return None,
            }
        } else if options && word.starts_with('-') && word != "-" {
            for (at, flag) in word[1..].char_indices() {
                match flag {
                    'r' | 'R' => recursive = true,
                    'F' => syntax = GrepSyntax::Fixed,
                    'G' => syntax = GrepSyntax::Basic,
                    'E' => syntax = GrepSyntax::Extended,
                    'i' => ignore_case = true,
                    'n' | 'H' | 'h' | 's' | 'a' | 'o' => {}
                    'w' => word_match = true,
                    'x' => line_match = true,
                    'e' => {
                        explicit = true;
                        let tail = &word[at + 2..];
                        patterns
                            .push(if tail.is_empty() { words.next()? } else { tail }.to_owned());
                        break;
                    }
                    _ => return None,
                }
            }
        } else if positional.is_none() {
            positional = Some(word);
        }
    }
    if !explicit {
        patterns.push(positional?.to_owned());
    }
    let patterns = patterns
        .iter()
        .flat_map(|pattern| pattern.split('\n'))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if patterns
        .iter()
        .any(|pattern| pattern.contains('\0') || ignore_case && !pattern.is_ascii())
    {
        return None;
    }
    let extent = if line_match {
        GrepExtent::Line
    } else if word_match {
        GrepExtent::Word
    } else {
        GrepExtent::Substring
    };
    GrepSearch::new(patterns, syntax, ignore_case, extent).map(|search| (search, recursive))
}
