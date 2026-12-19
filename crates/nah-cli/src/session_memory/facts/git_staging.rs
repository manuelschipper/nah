use std::collections::BTreeSet;

use nah_proto::ctx::{AbsolutePath, Ctx};
use nah_proto::effinterp_proto::{
    AttrValue, BoundaryReason, Effect, ExecutionEdgeKind, ExecutionNode, ExecutionNodeRef, Plan,
    ProvenanceKind, ResourceExpr, ResourceIdentity, Subject,
};
use nah_proto::labels::{Sensitivity, sensitivity};
use nah_proto::observation::{
    GIT_STAGING_PURPOSE, GitReadKind, Observation, ObservationQuery, ObservationValue, Observed,
};
use serde::Serialize;

use super::{CallFacts, MAX_SELECTED_PATHS, World, argv_literal, concrete_path};

/// `git add` or `git commit`, by what it takes into the index or history.
#[derive(Serialize)]
pub(in crate::session_memory) struct GitStaging {
    #[serde(skip)]
    plan_index: usize,
    #[serde(skip)]
    effect: usize,
    pub(in crate::session_memory) worktree: String,
    /// The paths it takes from the working tree: those the plan shows `git
    /// add` reading, or a commit's pathspecs. A folder takes what is below.
    pub(in crate::session_memory) paths: Vec<String>,
    /// It takes files no path names: `git add -A`, every tracked change
    /// (`commit -a`, `--patch`), or a pathspec Nah cannot read.
    pub(in crate::session_memory) unnamed: bool,
    /// A commit, which takes only tracked files from the working tree, and
    /// what the index holds. Only a commit of pathspecs alone leaves the
    /// index out, but an option's value Nah misreads as a pathspec would
    /// then hide it, so every commit counts the index.
    pub(in crate::session_memory) commit: bool,
    /// Ignored files too (`git add -f`).
    pub(in crate::session_memory) forced: bool,
}

/// Git staging takes the plan's reads for `git add` or `git stage`, and the
/// invocation's pathspecs for `git commit`.
pub(super) fn project_git_staging(
    plan: &Plan,
    plan_index: usize,
    index: usize,
    world: &dyn World,
) -> Option<GitStaging> {
    let effect = &plan.effects[index];
    let ResourceExpr::Concrete {
        identity:
            ResourceIdentity::GitRepository {
                worktree: Some(worktree),
                ..
            },
    } = &effect.resource
    else {
        return None;
    };
    let worktree = world.canonical(concrete_path(worktree)?);
    let node = plan
        .execution_graph
        .nodes
        .get(effect.execution.0 as usize)?;
    // A word Nah cannot read is `None`.
    let words: Vec<Option<&str>> = node.argv.iter().map(argv_literal).collect();
    let subcommand = words
        .iter()
        .position(|word| matches!(word, Some("add" | "stage" | "commit")))?;
    let commit = words[subcommand] == Some("commit");
    if commit
        != matches!(
            effect.operation.as_str(),
            "git.ref_update" | "git.history_rewrite"
        )
    {
        return None;
    }
    let options = &words[subcommand + 1..];
    if !commit {
        let reads: Vec<String> = plan
            .effects
            .iter()
            .filter(|read| {
                read.execution == effect.execution && read.operation.as_str() == "filesystem.read"
            })
            .filter_map(|read| concrete_path(&read.resource))
            .map(|path| world.canonical(path))
            .collect();
        let forced = options
            .iter()
            .take_while(|word| **word != Some("--"))
            .flatten()
            .any(|word| {
                if word.starts_with("--") {
                    word.len() > 2 && "--force".starts_with(word)
                } else {
                    word.starts_with('-') && word.contains('f')
                }
            });
        return Some(GitStaging {
            plan_index,
            effect: index,
            worktree,
            unnamed: reads.is_empty(),
            paths: reads,
            commit: false,
            forced,
        });
    }
    // Pathspecs are relative to where git runs: the call's folder, moved by
    // each `-C` before the subcommand.
    let mut base = node
        .cwd
        .as_ref()
        .and_then(concrete_path)
        .map_or_else(|| worktree.clone(), str::to_owned);
    for pair in words[..subcommand].windows(2) {
        if let [Some("-C"), Some(folder)] = pair {
            base = if folder.starts_with('/') {
                (*folder).to_owned()
            } else {
                format!("{base}/{folder}")
            };
        }
    }
    let (pathspecs, all) = commit_selection(options)?;
    let unnamed = all.is_some()
        || pathspecs.iter().any(|spec| {
            spec.is_none_or(|spec| spec.starts_with(':') || spec.contains(['*', '?', '[']))
        });
    Some(GitStaging {
        plan_index,
        effect: index,
        worktree,
        paths: pathspecs
            .into_iter()
            .flatten()
            .map(|spec| {
                world.canonical(&if spec.starts_with('/') {
                    spec.to_owned()
                } else {
                    format!("{base}/{spec}")
                })
            })
            .collect(),
        unnamed,
        commit: true,
        forced: false,
    })
}

/// Recognize broad requests the Git model has left without a content read.
fn broad_staging_request(node: &ExecutionNode, staging: &GitStaging) -> bool {
    let words: Vec<_> = node.argv.iter().map(argv_literal).collect();
    let Some(subcommand) = words
        .iter()
        .position(|word| matches!(word, Some("add" | "stage" | "commit")))
    else {
        return false;
    };
    let args = &words[subcommand + 1..];
    if staging.commit {
        return commit_selection(args)
            .is_some_and(|(paths, all)| paths.is_empty() && all == Some(CommitAll::Tracked));
    }
    if args.last() == Some(&Some("."))
        && staging.paths.len() == 1
        && args[..args.len() - 1]
            .iter()
            .all(|word| word.is_some_and(|word| word.starts_with('-')))
    {
        return true;
    }
    staging.paths.is_empty()
        && args
            .iter()
            .take_while(|word| **word != Some("--"))
            .filter_map(|word| *word)
            .filter_map(|word| match word {
                "--all" | "--no-ignore-removal" => Some(true),
                "--no-all" | "--ignore-removal" => Some(false),
                _ => word
                    .strip_prefix('-')
                    .filter(|flags| !flags.starts_with('-') && flags.contains('A'))
                    .map(|_| true),
            })
            .last()
            == Some(true)
}

/// The pre-call answer applies if no visible mutation or unknown execution
/// can reach Git before it selects content.
fn staging_answer_applies(plan: &Plan, read: &Effect) -> bool {
    let graph = &plan.execution_graph;
    let mut after = BTreeSet::new();
    if let Subject::Shell { source, .. } = &plan.subject {
        // Launch evidence names the command site even when a node's own
        // span names the assignment that supplied its arguments.
        let mut launches = Vec::new();
        for edge in &graph.edges {
            if edge.from != graph.entry || edge.kind != ExecutionEdgeKind::Launch || edge.cycle {
                continue;
            }
            let Some(ProvenanceKind::SourceSpan { start, end }) = edge
                .evidence
                .first()
                .and_then(|reference| plan.provenance.get(reference.0 as usize))
                .map(|provenance| &provenance.kind)
            else {
                return false;
            };
            launches.push((*start as usize, *end as usize, edge.to));
        }
        launches.sort_unstable();
        let mut previous = 0;
        let mut saw_read = false;
        for (index, (start, end, node)) in launches.into_iter().enumerate() {
            let Some(gap) = source.get(previous..start) else {
                return false;
            };
            // Only an explicitly sequential list proves what runs after
            // this staging execution. A pipeline, loop or background job
            // can run the same selection against a different index.
            let sequential = if index == 0 {
                gap.trim().is_empty()
            } else {
                matches!(gap.trim(), "&&" | "||" | ";")
                    || (gap.trim().is_empty() && gap.contains('\n'))
            };
            if !sequential {
                return false;
            }
            if saw_read {
                after.insert(node);
            }
            saw_read |= node == read.execution;
            previous = end;
        }
        if !saw_read
            || !source
                .get(previous..)
                .is_some_and(|tail| matches!(tail.trim(), "" | ";"))
        {
            return false;
        }
    } else if read.execution != graph.entry {
        return false;
    }

    // Git takes its worktree selection before running its VCS hooks.
    after.extend(graph.edges.iter().filter_map(|edge| {
        (edge.from == read.execution && edge.kind == ExecutionEdgeKind::VcsHook && !edge.cycle)
            .then_some(edge.to)
    }));
    let mut pending: Vec<_> = after.iter().copied().collect();
    while let Some(node) = pending.pop() {
        for edge in &graph.edges {
            if edge.from == node && !edge.cycle && after.insert(edge.to) {
                pending.push(edge.to);
            }
        }
    }

    let mutates = |effect: &Effect| {
        matches!(effect.operation.domain(), "filesystem" | "git")
            && !matches!(effect.operation.as_str(), "filesystem.read" | "git.read")
            && !(effect.execution == read.execution
                && matches!(
                    effect.operation.as_str(),
                    "git.index_write" | "git.ref_update" | "git.history_rewrite"
                ))
    };
    if plan
        .effects
        .iter()
        .any(|effect| mutates(effect) && !after.contains(&effect.execution))
    {
        return false;
    }
    plan.boundaries.iter().enumerate().all(|(index, boundary)| {
        if !boundary
            .domains
            .iter()
            .any(|domain| matches!(domain.0.as_str(), "filesystem" | "git" | "process"))
        {
            return true;
        }
        if let Some(node) = graph.nodes.iter().position(|node| {
            node.boundary
                .is_some_and(|reference| reference.0 as usize == index)
        }) {
            return after.contains(&ExecutionNodeRef(node as u32));
        }
        if boundary.provenance.is_empty() {
            return false;
        }
        let mut owners = plan
            .effects
            .iter()
            .filter(|effect| {
                boundary
                    .provenance
                    .iter()
                    .all(|reference| effect.provenance.contains(reference))
            })
            .peekable();
        owners.peek().is_some()
            && owners.all(|effect| {
                after.contains(&effect.execution)
                    || (effect.execution == read.execution
                        && boundary.reason == BoundaryReason::UNMODELED_HOOKS)
            })
    })
}

/// The Git answer bound to the model's directory, kind and arguments. Two
/// queries with these same arguments can ask about different earlier changes;
/// their answers cannot be assigned to an execution by the arguments alone.
fn observed_staging_paths<'a>(
    read: &Effect,
    kind: GitReadKind,
    observation: Option<&'a Observation>,
) -> Option<&'a [AbsolutePath]> {
    let attrs = &read.attributes;
    if attrs.get("content_pathspec_unknown") == Some(&AttrValue::Bool(true)) {
        return None;
    }
    let equals = |key, values: &[String]| {
        matches!(
            attrs.get(key),
            Some(AttrValue::List(items)) if items.len() == values.len()
                && items.iter().zip(values).all(
                    |(item, value)| matches!(item, AttrValue::String(text) if text == value)
                )
        )
    };
    let mut matches = observation?.facts().iter().filter_map(|fact| {
        let ObservationQuery::GitRead {
            requested, selection, ..
        } = fact.query()
        else {
            return None;
        };
        (selection.kind == kind
            && selection.repository == nah_proto::observation::GitReadRepository::from_attributes(attrs)
            && matches!(attrs.get("content_directory"), Some(AttrValue::String(dir)) if dir == requested)
            && equals("content_pathspecs", &selection.pathspecs)
            && equals("content_pathspec_options", &selection.pathspec_options)
            && equals("content_revisions", &selection.revisions)
            && equals("content_revision_options", &selection.revision_options))
        .then_some((selection, fact.value()))
    });
    let (selection, answer) = matches.next()?;
    if matches.next().is_some()
        || selection.user_configuration_changed
        || !selection.changes.is_empty()
        || !selection.intents.is_empty()
    {
        return None;
    }
    match answer {
        ObservationValue::GitRead {
            observed: Observed::Ok { value },
        } => Some(value),
        _ => None,
    }
}

#[derive(PartialEq, Eq)]
enum CommitAll {
    Tracked,
    Interactive,
}

/// A commit's pathspecs, with `None` where Nah cannot read one, and whether
/// it stages all tracked changes or selects interactively. A dry run has
/// neither.
fn commit_selection<'a>(
    words: &[Option<&'a str>],
) -> Option<(Vec<Option<&'a str>>, Option<CommitAll>)> {
    // Long options whose value is the next word unless attached with `=`.
    const VALUED: &[&str] = &[
        "--message",
        "--file",
        "--reuse-message",
        "--reedit-message",
        "--fixup",
        "--squash",
        "--author",
        "--date",
        "--template",
        "--cleanup",
        "--trailer",
        "--pathspec-from-file",
    ];
    let (mut pathspecs, mut all) = (Vec::new(), None);
    let mut words = words.iter().copied();
    let mut options = true;
    while let Some(word) = words.next() {
        let Some(text) = word.filter(|text| options && text.starts_with('-') && *text != "-")
        else {
            pathspecs.push(word);
            continue;
        };
        if text == "--" {
            options = false;
        } else if text.starts_with("--") {
            let (name, attached) = text
                .split_once('=')
                .map_or((text, false), |(name, _)| (name, true));
            match name {
                "--all" => all = Some(CommitAll::Tracked),
                "--patch" | "--interactive" => all = Some(CommitAll::Interactive),
                "--dry-run" => return None,
                // The paths are in a file Nah does not read.
                "--pathspec-from-file" => pathspecs.push(None),
                _ => {}
            }
            if VALUED.contains(&name) && !attached {
                words.next();
            }
        } else {
            // In a cluster like `-am MSG` or `-CHEAD`, a letter that takes a
            // value takes the rest of the word, else the next word.
            let letters = &text[1..];
            for (at, letter) in letters.char_indices() {
                match letter {
                    'a' => all = Some(CommitAll::Tracked),
                    'p' => all = Some(CommitAll::Interactive),
                    'm' | 'F' | 'C' | 'c' | 't' => {
                        if at + 1 == letters.len() {
                            words.next();
                        }
                        break;
                    }
                    // A value that is only ever attached.
                    'u' | 'S' => break,
                    _ => {}
                }
            }
        }
    }
    Some((pathspecs, all))
}

impl CallFacts {
    /// Enrich the replay's staging entries with the answer for that execution.
    /// The session rules still use the paths spelled in the original call.
    pub(crate) fn export_git_staging(
        &self,
        plans: &[&Plan],
        observation: Option<&Observation>,
        ctx: &Ctx,
        export: &mut serde_json::Value,
    ) {
        if self.staging.is_empty() {
            return;
        }
        let labels = observation
            .into_iter()
            .flat_map(Observation::facts)
            .find_map(|fact| match fact.value() {
                ObservationValue::CredentialFiles { labels } => Some(labels),
                _ => None,
            });
        for (index, staging) in self.staging.iter().enumerate() {
            let Some(plan) = plans.get(staging.plan_index) else {
                continue;
            };
            let effect = &plan.effects[staging.effect];
            let (key, purpose) = GIT_STAGING_PURPOSE;
            let (name, kind) = if staging.commit {
                ("addable-tracked", GitReadKind::AddableTracked)
            } else {
                ("addable", GitReadKind::Addable)
            };
            let read = plan.effects.iter().find(|read| {
                read.execution == effect.execution
                    && read.resource == effect.resource
                    && read.realm.is_host()
                    && read.operation.as_str() == "git.read"
                    && read.attributes.get(key) == Some(&AttrValue::String(purpose.into()))
                    && matches!(
                        read.attributes.get("content_selection"),
                        Some(AttrValue::String(selection)) if selection == name
                    )
                    && matches!(
                        read.attributes.get("content_pathspecs"),
                        Some(AttrValue::List(specs))
                            if specs.is_empty()
                                || !staging.commit && specs == &[AttrValue::String(".".into())]
                    )
            });
            if read.is_none()
                && !broad_staging_request(
                    &plan.execution_graph.nodes[effect.execution.0 as usize],
                    staging,
                )
            {
                continue;
            }
            let selected = read.and_then(|read| {
                observed_staging_paths(read, kind, observation)
                    .filter(|_| staging_answer_applies(plan, read))
            });
            let paths = selected.unwrap_or_default();
            let listed = &paths[..paths.len().min(MAX_SELECTED_PATHS)];
            let credential_paths = listed
                .iter()
                .filter(|path| {
                    let observed = labels.and_then(|labels| labels.get(*path)).copied();
                    let named = if observed.is_some() {
                        sensitivity::sensitivity_with_observed_content(
                            path.as_str(),
                            path,
                            ctx.home(),
                            ctx.platform(),
                        )
                    } else {
                        sensitivity::sensitivity(
                            path.as_str(),
                            path,
                            ctx.home(),
                            ctx.platform(),
                            false,
                        )
                    };
                    [observed, Some(named)].into_iter().flatten().any(|label| {
                        matches!(
                            label,
                            Sensitivity::EnvironmentSecret
                                | Sensitivity::CredentialSecret
                                | Sensitivity::KeyMaterial
                        )
                    })
                })
                .collect::<Vec<_>>();
            let entry = &mut export["staging"][index];
            entry["selection_observed"] = serde_json::json!(selected.is_some());
            // The observation carries paths without a completeness claim. The
            // live observer ordinarily answers for credential candidates.
            entry["full_selection_known"] = serde_json::json!(false);
            entry["selected_paths"] = serde_json::json!(listed);
            entry["selected_total"] = serde_json::json!(selected.map(<[_]>::len));
            entry["credential_paths"] = serde_json::json!(credential_paths);
            if staging.paths.is_empty() {
                entry["paths"] = entry["selected_paths"].clone();
            }
        }
    }
}
