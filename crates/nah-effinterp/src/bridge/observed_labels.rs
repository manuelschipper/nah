//! The labels the shipped guards read for each effect's selection: what
//! sensitivity propagation recorded, served to the matcher as its label
//! provider.

use nah_proto::effects;
use nah_proto::effects::Knowledge::Known;
use nah_proto::observation::{
    EnvObservation, Observation, ObservationQuery, ObservationValue, Observed, PathKind,
};
use std::collections::{BTreeMap, BTreeSet};

use super::gap_classes::GapCheck;
use super::git_content_selection::{change_leaves_add_candidates, stages_git_add_selection};
use super::guard_host_facts::observed_git_root;
use nah_proto::labels::Sensitivity;
use nah_proto::labels::lexical_path::{lexically_contains, same_path};

/// Whether the earlier staging change `change` writes or deletes `path`.
fn staging_change_reaches(
    change: &nah_proto::observation::StagingChange,
    path: &str,
    platform: nah_proto::ctx::Platform,
) -> bool {
    match change.operation {
        nah_proto::observation::StagingOperation::Write { .. } => {
            same_path(&change.path, path, platform)
        }
        nah_proto::observation::StagingOperation::Delete { recursive } => {
            same_path(&change.path, path, platform)
                || recursive && lexically_contains(&change.path, path, platform)
        }
    }
}

/// Nah's labels for the host filesystem selections the plan's effects make,
/// answered from the observation this conversion binds: the path
/// annotations' sensitivity catalog, search reach and scope, the sensitivity
/// of a selection's observed descendants, and the kind of an observed path.
/// Each effect's selection carries the labels its own annotation resolved,
/// so an annotation on one effect never labels another effect on that path.
/// A selection no effect made with an observed label is unknown, never
/// unlabeled.
pub(super) struct ObservedLabels<'a> {
    pub(super) view: &'a crate::plan_view::PlanView<'a>,
    pub(super) observation: &'a Observation,
    /// The working directory the invocation runs in, from which Git
    /// discovers the repository a Git discard selects in.
    pub(super) invocation_cwd: &'a str,
    /// The concrete paths each effect selects, by the effect; a finite
    /// union's members under the effect that selects the union.
    pub(super) paths:
        BTreeMap<(effinterp_proto::EffectId, String), BTreeSet<effinterp_matcher::LabelId>>,
    /// Every labeled path, whichever effect selected it: a labeled directory
    /// lends its labels to what the observation shows it encloses.
    pub(super) directories: BTreeMap<String, BTreeSet<effinterp_matcher::LabelId>>,
    /// Pattern and subtree selections, labeled as the whole selection the
    /// annotation resolved; a finite union is labeled by its members' paths.
    pub(super) selections: Vec<(
        effinterp_proto::EffectId,
        effinterp_proto::ResourceExpr,
        BTreeSet<effinterp_matcher::LabelId>,
    )>,
    /// The labels each write leaves in the file it names, from what flows
    /// into it, for a later Git staging selection that takes the file.
    pub(super) written: BTreeMap<effinterp_proto::EffectId, Vec<nah_proto::labels::Sensitivity>>,
}

pub(super) fn file_content_labels(
    observation: &Observation,
) -> Option<&BTreeMap<nah_proto::ctx::AbsolutePath, nah_proto::labels::Sensitivity>> {
    observation
        .facts()
        .iter()
        .find_map(|fact| match fact.value() {
            ObservationValue::CredentialFiles { labels } => Some(labels),
            _ => None,
        })
}

impl ObservedLabels<'_> {
    fn git_tree_path_labels(
        &self,
        worktree: &effinterp_proto::ResourceExpr,
        path: &str,
    ) -> Option<BTreeSet<effinterp_matcher::LabelId>> {
        let platform = self.view.authority().platform();
        match worktree {
            effinterp_proto::ResourceExpr::Literal { value: worktree }
            | effinterp_proto::ResourceExpr::Concrete {
                identity: effinterp_proto::ResourceIdentity::FsPath { path: worktree },
            } => nah_proto::ctx::AbsolutePath::new(platform, worktree.clone())
                .ok()
                .map(|worktree| {
                    let selected = nah_proto::ctx::AbsolutePath::new(
                        platform,
                        nah_proto::labels::join_lexical_path(worktree.as_str(), path, platform),
                    )
                    .expect("tree path joined to an absolute worktree");
                    Self::sensitivity_label_ids(&[nah_proto::labels::sensitivity::sensitivity(
                        path,
                        &selected,
                        self.view.authority().home(),
                        self.view.path_identity(selected.as_str()),
                        false,
                    )])
                }),
            // An environment credential's basename is known even when a
            // conditional directory change left its repository unnamed.
            _ if nah_proto::labels::sensitivity::environment_file(path, platform) => {
                Some(Self::sensitivity_label_ids(&[
                    nah_proto::labels::Sensitivity::EnvironmentSecret,
                ]))
            }
            _ => None,
        }
    }

    /// Observations add inclusion to a broad Git read. Named paths keep their
    /// own labels even when an observation is empty or selects other files.
    fn git_content_labels(
        &self,
        id: &effinterp_proto::EffectId,
    ) -> Option<BTreeSet<effinterp_matcher::LabelId>> {
        let paths = self.git_content_paths(id, GapCheck::Danger)?;
        Some(Self::sensitivity_label_ids(
            &paths.into_values().flatten().collect::<Vec<_>>(),
        ))
    }

    /// The names a staging block can tell the user to leave out.
    pub(super) fn staged_secret_paths(&self) -> BTreeMap<usize, Vec<String>> {
        self.view
            .plan()
            .effects
            .iter()
            .enumerate()
            .filter(|(_, effect)| stages_git_add_selection(effect))
            .filter_map(|(index, effect)| {
                let paths = self.git_content_paths(&effect.id, GapCheck::Danger)?;
                Some((
                    index,
                    paths
                        .into_iter()
                        .filter_map(|(path, labels)| {
                            labels
                                .iter()
                                .any(|label| {
                                    matches!(
                                        label,
                                        Sensitivity::EnvironmentSecret
                                            | Sensitivity::CredentialSecret
                                            | Sensitivity::KeyMaterial
                                    )
                                })
                                .then_some(path)
                        })
                        .collect(),
                ))
            })
            .collect()
    }

    /// The staging selections that take only environment files Git already
    /// holds, each with those files: a `git add`, commit or stash selection
    /// that takes at least one file labelled `EnvironmentSecret`, where
    /// every such file is one the `HEAD` commit holds, whose working copy
    /// the observer read and found to add no literal credential assignment
    /// to that commit (`worktree_credential_free` of
    /// `ObservationValue::CommittedFiles`), and that no earlier step of the
    /// call writes or deletes. A stash also saves the index, so a stash
    /// selection further needs the file's index entry proven the same way
    /// (`index_credential_free`) and no earlier Git step of the call that
    /// may change the index. Staging, committing or stashing such a change
    /// stores settings where the file's earlier content already is; a new
    /// or rotated credential in an earlier call's edit (`OPENAI_API_KEY=` in
    /// a tracked `.env`, then `git commit -am`) gets no excuse, nor does a
    /// file whose change was not read. A call that also prints Git contents
    /// (`git add -A && git diff --cached`, `git stash && git stash show -p`)
    /// or holds a Git step Nah does not read gets none: what such a step
    /// shows after the call's own staging is not observed, and it may print
    /// the staged change.
    /// Excuse check: any gap that can run before the selection, of any
    /// domain, and any Git gap in the call, defeats it.
    pub(super) fn staging_only_committed_environment_files(&self) -> BTreeMap<usize, Vec<String>> {
        use super::git_content_selection::{may_precede, staging_changes};
        use super::shell_order::shell_effects_spelled_in_order;
        use super::startup_sources::file_mutation;
        let Some((worktree_credential_free, index_credential_free)) = self
            .observation
            .facts()
            .iter()
            .find_map(|fact| match fact.value() {
                ObservationValue::CommittedFiles {
                    worktree_credential_free,
                    index_credential_free,
                    ..
                } => Some((worktree_credential_free, index_credential_free)),
                _ => None,
            })
        else {
            return BTreeMap::new();
        };
        let plan = self.view.plan();
        let prints_environment_file = |effect: &effinterp_proto::Effect| {
            effect.operation.as_str() == "git.read"
                && effect.attributes.contains_key("disclosure")
                && self
                    .git_content_paths(&effect.id, GapCheck::Excuse)
                    .is_none_or(|paths| {
                        paths
                            .values()
                            .any(|labels| labels.contains(&Sensitivity::EnvironmentSecret))
                    })
        };
        // A Git step Nah does not read, such as `git format-patch --stdout`,
        // may print the staged change as well. A staging call takes its
        // selection before anything else it does (`may_precede`), so a gap
        // of its own (`git commit --no-edit`) cannot. The hooks a commit may
        // run are a process gap, not a Git one.
        let staging_calls = plan
            .effects
            .iter()
            .filter(|effect| stages_git_add_selection(effect))
            .map(|effect| effect.execution)
            .collect::<BTreeSet<_>>();
        if plan.effects.iter().any(prints_environment_file)
            || plan.boundaries.iter().enumerate().any(|(index, boundary)| {
                boundary
                    .domains
                    .iter()
                    .any(|domain| domain.0.as_str() == "git")
                    && plan
                        .boundary_execution(index)
                        .is_none_or(|execution| !staging_calls.contains(&execution))
            })
        {
            return BTreeMap::new();
        }
        let platform = self.view.authority().platform();
        plan.effects
            .iter()
            .enumerate()
            // Pathspecs Nah could not read (`--pathspec-from-file=.env`,
            // unknown magic) leave the selection's own reads unknown.
            .filter(|(_, effect)| {
                stages_git_add_selection(effect)
                    && effect.attributes.get("content_pathspec_unknown")
                        != Some(&effinterp_proto::AttrValue::Bool(true))
            })
            .filter_map(|(index, effect)| {
                let paths = self.git_content_paths(&effect.id, GapCheck::Excuse)?;
                // A step Nah cannot read that may run first may have put
                // anything in the file, whatever the gap's domains say:
                // `sops -d -i .env` and `op inject -o .env` leave only a
                // credential or network gap.
                if plan.boundaries.iter().enumerate().any(|(boundary, _)| {
                    may_precede(plan, effect, plan.boundary_execution(boundary).map(|node| node.0))
                }) {
                    return None;
                }
                let (described, _) = staging_changes(plan, effect, self.view.authority().platform());
                // Any earlier step that may change what the path holds,
                // also one the staging changes do not describe, such as the
                // hard link of `ln -f .env.local .env`.
                let changed_first = |path: &str| {
                    plan.effects.iter().any(|other| {
                        file_mutation(other) && matches!(
                            &other.resource,
                            effinterp_proto::ResourceExpr::Concrete {
                                identity: effinterp_proto::ResourceIdentity::FsPath { path: changed },
                            } if same_path(changed, path, platform)
                        ) && may_precede(plan, effect, Some(other.execution.0))
                            && !shell_effects_spelled_in_order(plan, effect, other)
                    })
                };
                let environment = paths
                    .into_iter()
                    .filter(|(_, labels)| labels.contains(&Sensitivity::EnvironmentSecret))
                    .map(|(path, _)| path)
                    .collect::<Vec<_>>();
                // A stash saves the index beside the working copy. The
                // observed index is the one before the call, so an earlier
                // Git step that may write it (`git add .env && git stash`)
                // leaves what the stash saves unproven.
                let stash = effect.attributes.get("stash")
                    == Some(&effinterp_proto::AttrValue::Bool(true));
                let index_changed_first = plan.effects.iter().any(|other| {
                    (other.operation.as_str() == "git.index_write"
                        || stages_git_add_selection(other))
                        && may_precede(plan, effect, Some(other.execution.0))
                });
                let proven = |free: &BTreeSet<_>, path: &str| {
                    free.iter()
                        .any(|held: &nah_proto::ctx::AbsolutePath| held.as_str() == path)
                };
                if stash && index_changed_first {
                    return None;
                }
                (!environment.is_empty()
                    && environment.iter().all(|path| {
                        proven(worktree_credential_free, path)
                            && (!stash || proven(index_credential_free, path))
                            && !changed_first(path)
                            && !described
                                .iter()
                                .any(|(_, change)| staging_change_reaches(change, path, platform))
                    }))
                .then_some((index, environment))
            })
            .collect()
    }

    /// The files a broad Git read takes, each with the labels its content
    /// carries beyond its name. These filenames describe initial state.
    /// Possible filesystem or Git changes leave which files the invocation
    /// prints unestablished, except what a staging selection takes, which
    /// the observer answers for after the writes and deletes earlier calls
    /// make (`staging_changes`): a file one of them writes carries the labels
    /// of what was written into it last, and of every write that may have
    /// come after. Named-path evidence stands independently of this
    /// observation. A change in a call that starts after this one, such as
    /// the commit in `git add -A && git commit`, cannot alter what it
    /// selected. `check` says how the caller reads the answer: as what the
    /// selection stages (a danger check), or as proof that it leaves a
    /// named file out (an excuse check).
    fn git_content_paths(
        &self,
        id: &effinterp_proto::EffectId,
        check: GapCheck,
    ) -> Option<BTreeMap<String, Vec<nah_proto::labels::Sensitivity>>> {
        use super::git_content_selection::{
            earlier_changes, may_precede, observed_paths, ordered_intent, staging_changes,
        };
        let effect = self.view.effect_with_id(id)?;
        if !effect.attributes.contains_key("content_selection") {
            return None;
        }
        let unknown_pathspec = effect.attributes.get("content_pathspec_unknown")
            == Some(&effinterp_proto::AttrValue::Bool(true));
        let plan = self.view.plan();
        // What the selection stages is withheld by a gap that can come
        // before it: as a danger, only one of the Git launch's own reading;
        // as an excuse, any.
        if plan.boundaries.iter().enumerate().any(|(index, boundary)| {
            let execution = plan.boundary_execution(index).map(|node| node.0);
            if !check.weighs(plan, effect, index) || !may_precede(plan, effect, execution) {
                return false;
            }
            // The sudoers choice selects between separately modeled launches
            // of this command. It does not change what this Git launch reads.
            if sudo_target_choice(plan, index).is_some()
                && plan.execution_graph.edges.iter().any(|edge| {
                    Some(edge.from.0) == execution
                        && edge.to == effect.execution
                        && edge.kind == effinterp_proto::ExecutionEdgeKind::ToolModel
                        && !edge.cycle
                })
            {
                return false;
            }
            // Unknown pathspec magic, or pathspecs read from a file, widen this
            // read to repository candidates; its boundary must not erase the
            // positive inclusion they add.
            if unknown_pathspec
                && boundary.reason == effinterp_proto::BoundaryReason::UNRECOGNIZED_ARGUMENTS
                && boundary.domains == [effinterp_proto::Domain::new("git")]
                && boundary.affected_resource.as_ref() == Some(&effect.resource)
                && matches!(
                    boundary.detail.as_deref(),
                    Some(
                        "git pathspec magic is not observed"
                            | "git add pathspecs from a file are not observed"
                    )
                )
                && boundary
                    .provenance
                    .iter()
                    .any(|node| effect.provenance.contains(node))
            {
                return false;
            }
            boundary
                .domains
                .iter()
                .any(|domain| matches!(domain.0.as_str(), "filesystem" | "git" | "process"))
        }) {
            return None;
        }
        let (described, others) = if stages_git_add_selection(effect) {
            staging_changes(plan, effect, self.view.authority().platform())
        } else {
            (Vec::new(), earlier_changes(plan, effect))
        };
        let paths = observed_paths(
            plan,
            self.observation,
            effect,
            self.view.authority().platform(),
        )?;
        if !others.iter().all(|change| {
            ordered_intent(plan, change, effect)
                || change_leaves_add_candidates(plan, change, Some(paths))
        }) {
            return None;
        }
        let platform = self.view.authority().platform();
        let observed_content = super::git_content_selection::selection_in(
            plan,
            effect,
            self.view.authority().platform(),
        )
        .filter(|(_, selection)| selection.kind.takes_worktree_files())
        .and_then(|_| file_content_labels(self.observation));
        Some(
            paths
                .iter()
                .map(|path| {
                    let observed = observed_content.and_then(|content| content.get(path).copied());
                    let mut labels = observed
                        .filter(|label| *label != Sensitivity::None)
                        .into_iter()
                        .collect::<Vec<_>>();
                    for (change, described) in &described {
                        if !staging_change_reaches(described, path.as_str(), platform) {
                            continue;
                        }
                        match described.operation {
                            nah_proto::observation::StagingOperation::Write { append, .. } => {
                                if described.certain
                                    && !append
                                    && !super::label_propagation::partial_file_write(change)
                                {
                                    labels.clear();
                                }
                                for label in self.written.get(&change.id).into_iter().flatten() {
                                    if !labels.contains(label) {
                                        labels.push(*label);
                                    }
                                }
                            }
                            // A delete that may not run leaves what was written.
                            nah_proto::observation::StagingOperation::Delete { .. }
                                if described.certain =>
                            {
                                labels.clear()
                            }
                            nah_proto::observation::StagingOperation::Delete { .. } => {}
                        }
                    }
                    let home = self.view.authority().home();
                    let named = if observed.is_some() {
                        nah_proto::labels::sensitivity::sensitivity_with_observed_content(
                            path.as_str(),
                            path,
                            home,
                            self.view.path_identity(path.as_str()),
                        )
                    } else {
                        nah_proto::labels::sensitivity::sensitivity(
                            path.as_str(),
                            path,
                            home,
                            self.view.path_identity(path.as_str()),
                            false,
                        )
                    };
                    if named != Sensitivity::None && !labels.contains(&named) {
                        labels.push(named);
                    }
                    (path.as_str().to_owned(), labels)
                })
                .collect(),
        )
    }

    /// Whether the file `path` that the `git add` read `effect` names is one
    /// the add leaves out: what its own selection takes, once the call's
    /// earlier changes have run, holds no secret file of that name. Git does not stage an ignored file it is
    /// not forced to, an excluded one or one that already matches the index,
    /// so the name alone stages no secret. Names are compared by file name,
    /// so a differently spelled root still counts as staged.
    /// Excuse check: any gap that can run before the add defeats it.
    fn staging_leaves_out(&self, effect: &effinterp_proto::EffectId, path: &str) -> bool {
        let (key, purpose) = nah_proto::observation::GIT_STAGING_PURPOSE;
        let plan = self.view.plan();
        let Some(read) = self.view.effect_with_id(effect) else {
            return false;
        };
        if read.operation.as_str() != "filesystem.read"
            || read.attributes.get(key) != Some(&effinterp_proto::AttrValue::String(purpose.into()))
        {
            return false;
        }
        let name = |path: &str| path.rsplit(['/', '\\']).next().unwrap_or(path).to_owned();
        let identity = self.view.path_identity(path);
        let named = name(path);
        plan.effects
            .iter()
            .filter(|other| other.execution == read.execution && stages_git_add_selection(other))
            .any(|selection| {
                self.git_content_paths(&selection.id, GapCheck::Excuse)
                    .is_some_and(|paths| {
                        paths
                            .keys()
                            .all(|staged| !identity.same_name(&name(staged), &named))
                    })
            })
    }

    /// Record the labels `effect` resolved for one concrete path it selects.
    pub(super) fn record_path_labels(
        &mut self,
        effect: &effinterp_proto::EffectId,
        path: &str,
        labels: &effects::ResourceLabels,
        content: &[nah_proto::labels::Sensitivity],
    ) {
        let entry = Self::resource_label_ids(labels, content);
        self.directories
            .entry(path.to_owned())
            .or_default()
            .extend(entry.iter().cloned());
        self.paths
            .entry((effect.clone(), path.to_owned()))
            .or_default()
            .extend(entry);
    }

    /// Record what `effect` alone reads through links below `path`. Unlike
    /// [`Self::record_path_labels`], it labels no directory another effect's path inherits.
    pub(super) fn record_labels_through_links(
        &mut self,
        effect: &effinterp_proto::EffectId,
        path: &str,
        content: &[nah_proto::labels::Sensitivity],
    ) {
        self.paths
            .entry((effect.clone(), path.to_owned()))
            .or_default()
            .extend(Self::sensitivity_label_ids(content));
    }

    /// Record that `effect`'s link-following read of `selection` leaves it
    /// and every project through a link (`NahLabel::LinkedOutsideTree`).
    /// Like [`Self::record_labels_through_links`], it labels only this
    /// effect's selection, after its other labels are recorded.
    pub(super) fn record_linked_outside_tree(
        &mut self,
        effect: &effinterp_proto::EffectId,
        selection: &effinterp_proto::ResourceExpr,
    ) {
        let label =
            effinterp_matcher::LabelId(nah_proto::labels::NahLabel::LinkedOutsideTree.label_id());
        if let effinterp_proto::ResourceExpr::Concrete {
            identity: effinterp_proto::ResourceIdentity::FsPath { path },
        } = selection
        {
            if let Some(labels) = self.paths.get_mut(&(effect.clone(), path.clone())) {
                labels.insert(label);
            }
        } else if let Some((_, _, labels)) = self
            .selections
            .iter_mut()
            .find(|(owner, recorded, _)| owner == effect && recorded == selection)
        {
            labels.insert(label);
        }
    }

    /// Read the labels of one filesystem alternative, using its selection
    /// labels for a pattern and its path labels for a concrete entry.
    fn filesystem_selection_labels(
        &self,
        effect: &effinterp_proto::EffectId,
        selection: &effinterp_proto::ResourceExpr,
        label_selection: effinterp_matcher::LabelSelection,
    ) -> Option<BTreeSet<effinterp_matcher::LabelId>> {
        let (bound, _) = crate::observation_request::observation_bound(selection)?;
        if matches!(selection, effinterp_proto::ResourceExpr::Concrete { .. }) {
            return self.path_labels(effect, &bound, label_selection);
        }
        let (_, _, recorded) = self
            .selections
            .iter()
            .find(|(owner, recorded, _)| owner == effect && recorded == selection)?;
        let mut labels = recorded.clone();
        if label_selection == effinterp_matcher::LabelSelection::ResourceOrAncestorDirectory {
            labels.extend(self.enclosing_directory_labels(&bound, true));
        }
        Some(labels)
    }

    /// Record the labels `effect` resolved for a pattern or subtree selection.
    pub(super) fn record_selection_labels(
        &mut self,
        effect: &effinterp_proto::EffectId,
        selection: &effinterp_proto::ResourceExpr,
        labels: &effects::ResourceLabels,
        content: &[nah_proto::labels::Sensitivity],
    ) {
        let entry = Self::resource_label_ids(labels, content);
        match self
            .selections
            .iter_mut()
            .find(|(owner, recorded, _)| owner == effect && recorded == selection)
        {
            Some((_, _, recorded)) => recorded.extend(entry),
            None => self
                .selections
                .push((effect.clone(), selection.clone(), entry)),
        }
    }

    /// The matcher label ids of the sensitivity labels a selection's content
    /// carries; `Sensitivity::None` is no label.
    fn sensitivity_label_ids(
        content: &[nah_proto::labels::Sensitivity],
    ) -> BTreeSet<effinterp_matcher::LabelId> {
        content
            .iter()
            .filter(|sensitivity| **sensitivity != nah_proto::labels::Sensitivity::None)
            .map(|sensitivity| {
                effinterp_matcher::LabelId(
                    nah_proto::labels::NahLabel::Sensitivity(*sensitivity).label_id(),
                )
            })
            .collect()
    }

    /// The matcher label ids one selection carries: its content's
    /// sensitivity, what it selects (project, home, root) and its system or
    /// home scope.
    fn resource_label_ids(
        labels: &effects::ResourceLabels,
        content: &[nah_proto::labels::Sensitivity],
    ) -> BTreeSet<effinterp_matcher::LabelId> {
        use nah_proto::labels::NahLabel;
        let mut entry = Self::sensitivity_label_ids(content);
        for (reach, label) in [
            (labels.selects_project, NahLabel::SelectsProject),
            (labels.selects_home, NahLabel::SelectsHome),
            (labels.selects_root, NahLabel::SelectsRoot),
        ] {
            if reach == effects::Reach::Yes {
                entry.insert(effinterp_matcher::LabelId(label.label_id()));
            }
        }
        match labels.scope {
            Known(nah_proto::labels::PathScope::System) => {
                entry.insert(effinterp_matcher::LabelId(NahLabel::SystemScope.label_id()));
            }
            Known(nah_proto::labels::PathScope::Home) => {
                entry.insert(effinterp_matcher::LabelId(NahLabel::HomeScope.label_id()));
            }
            _ => {}
        }
        entry
    }

    /// The labels of recorded directories the observation shows enclose
    /// `path`, and `path` itself when `inclusive`.
    fn enclosing_directory_labels(
        &self,
        path: &str,
        inclusive: bool,
    ) -> BTreeSet<effinterp_matcher::LabelId> {
        let platform = self.view.authority().platform();
        self.directories
            .iter()
            .filter(|(ancestor, _)| {
                (inclusive && ancestor.as_str() == path
                    || ancestor.as_str() != path
                        && nah_proto::labels::lexically_contains(ancestor, path, platform))
                    && self
                        .view
                        .observed_path(ancestor)
                        .is_some_and(|value| value.kind() == PathKind::Directory)
            })
            .flat_map(|(_, inherited)| inherited.iter().cloned())
            .collect()
    }

    /// The labels `effect` recorded for the concrete `path`, with those of
    /// the observed directories enclosing it when the query asks for
    /// ancestors. `None` when the effect recorded nothing for that path: its
    /// labels are unknown, not absent.
    fn path_labels(
        &self,
        effect: &effinterp_proto::EffectId,
        path: &str,
        selection: effinterp_matcher::LabelSelection,
    ) -> Option<BTreeSet<effinterp_matcher::LabelId>> {
        let mut labels = self.paths.get(&(effect.clone(), path.to_owned()))?.clone();
        if selection == effinterp_matcher::LabelSelection::ResourceOrAncestorDirectory {
            labels.extend(self.enclosing_directory_labels(path, false));
        }
        Some(labels)
    }
}

impl ObservedLabels<'_> {
    /// Which side of the observed Git root a Git discard's selection names:
    /// each path in its `selections` is the observed or explicitly named
    /// root or a named path, and `:/` names the top. With neither kind of
    /// root established, every path is a named path and the top is unknown.
    /// A selection the engine could not list is unknown.
    fn git_selection_labels(
        &self,
        effect: &effinterp_proto::EffectId,
    ) -> Option<BTreeSet<effinterp_matcher::LabelId>> {
        use nah_proto::labels::NahLabel;
        let effect = self.view.effect_with_id(effect)?;
        if effect.operation.as_str() == "git.read" {
            let effinterp_proto::ResourceExpr::Concrete {
                identity:
                    effinterp_proto::ResourceIdentity::GitRepository {
                        worktree, git_dir, ..
                    },
            } = &effect.resource
            else {
                return None;
            };
            if let Some(effinterp_proto::AttrValue::String(path)) = effect.attributes.get("path") {
                // A bare repository has no working tree. Its explicit metadata
                // path anchors the logical tree path's name, not a host file.
                return self
                    .git_tree_path_labels(worktree.as_deref().or(git_dir.as_deref())?, path);
            }
            return None;
        }
        let Some(effinterp_proto::AttrValue::List(selections)) =
            effect.attributes.get("selections")
        else {
            return None;
        };
        // Naming a worktree establishes its root independently of which
        // metadata directory or index Git reads. This labels the selection,
        // not a state proof: an unknown repository still has no state fact.
        let root = match effect.attributes.get("content_work_tree") {
            Some(effinterp_proto::AttrValue::String(path)) => Some(path.clone()),
            _ => observed_git_root(self.view, self.observation, self.invocation_cwd, effect),
        };
        let label = |label: NahLabel| effinterp_matcher::LabelId(label.label_id());
        let mut labels = BTreeSet::new();
        if effect.attributes.get("selects_top") == Some(&effinterp_proto::AttrValue::Bool(true)) {
            root.as_ref()?;
            labels.insert(label(NahLabel::GitSelectsRoot));
        }
        for selection in selections {
            let effinterp_proto::AttrValue::String(path) = selection else {
                return None;
            };
            labels.insert(label(if root.as_ref() == Some(path) {
                NahLabel::GitSelectsRoot
            } else {
                NahLabel::GitSelectsNamedPath
            }));
        }
        Some(labels)
    }
}

impl effinterp_matcher::LabelProvider for ObservedLabels<'_> {
    fn labels(
        &self,
        observation: &effinterp_matcher::ObservationBinding,
        resource: effinterp_matcher::LabelResource<'_>,
    ) -> effinterp_matcher::LabelStatus {
        use effinterp_matcher::LabelStatus;
        if observation.0 != nah_proto::labels::LABEL_OBSERVATION {
            return LabelStatus::Unknown;
        }
        let labels = match (resource.identity, resource.effect) {
            (effinterp_proto::ResourceIdentity::FsPath { path }, Some(effect))
                if resource.realm.is_host() =>
            {
                self.path_labels(effect, path, resource.selection)
                    .map(|mut labels| {
                        if self.staging_leaves_out(effect, path) {
                            labels.retain(|label| {
                                !Self::sensitivity_label_ids(&[
                                    nah_proto::labels::Sensitivity::EnvironmentSecret,
                                    nah_proto::labels::Sensitivity::CredentialSecret,
                                    nah_proto::labels::Sensitivity::KeyMaterial,
                                    nah_proto::labels::Sensitivity::NahSigningKey,
                                    nah_proto::labels::Sensitivity::OtherSensitive,
                                ])
                                .contains(label)
                            });
                        }
                        labels
                    })
            }
            (effinterp_proto::ResourceIdentity::GitRepository { .. }, Some(effect)) => {
                self.git_selection_labels(effect)
            }
            _ => None,
        };
        let added = resource
            .realm
            .is_host()
            .then(|| {
                resource
                    .effect
                    .and_then(|effect| self.git_content_labels(effect))
            })
            .flatten();
        let labels = match (labels, added) {
            (Some(mut named), Some(observed)) => {
                named.extend(observed);
                Some(named)
            }
            (named, observed) => named.or(observed),
        };
        labels.map_or(LabelStatus::Unknown, |labels| {
            LabelStatus::Known(labels.into_iter().collect())
        })
    }

    fn path_kind(
        &self,
        observation: &effinterp_matcher::ObservationBinding,
        realm: &effinterp_proto::ExecutionRealm,
        path: &effinterp_proto::ResourceExpr,
    ) -> effinterp_matcher::PathKindStatus {
        use effinterp_matcher::{ObservedPathKind, PathKindStatus};
        if observation.0 != nah_proto::labels::LABEL_OBSERVATION || !realm.is_host() {
            return PathKindStatus::Unknown;
        }
        // A pattern is typed by the directory that bounds it.
        crate::observation_request::observation_bound(path)
            .and_then(|(path, _)| self.view.observed_path(&path))
            .map_or(PathKindStatus::Unknown, |value| {
                PathKindStatus::Known(match value.kind() {
                    PathKind::Directory => Some(ObservedPathKind::Directory),
                    PathKind::File => Some(ObservedPathKind::File),
                    PathKind::Missing => Some(ObservedPathKind::Missing),
                    PathKind::Symlink | PathKind::Fifo | PathKind::Other => None,
                })
            })
    }

    fn selection_labels(
        &self,
        observation: &effinterp_matcher::ObservationBinding,
        resource: effinterp_matcher::SelectionLabelResource<'_>,
    ) -> effinterp_matcher::LabelStatus {
        use effinterp_matcher::{LabelStatus, SelectionTarget};
        if observation.0 != nah_proto::labels::LABEL_OBSERVATION {
            return LabelStatus::Unknown;
        }
        let labels = match resource.target {
            SelectionTarget::Filesystem(_) if !resource.realm.is_host() => None,
            SelectionTarget::Filesystem(_) if resource.effect.is_none() => None,
            SelectionTarget::Filesystem(selection) => {
                let effect = resource.effect.expect("an effect's own selection");
                if let Some(members) = crate::observation_request::finite_members(selection) {
                    let mut labels = BTreeSet::new();
                    let mut complete = true;
                    for member in members {
                        if let Some(found) =
                            self.filesystem_selection_labels(effect, member, resource.selection)
                        {
                            labels.extend(found);
                        } else {
                            complete = false;
                        }
                    }
                    let labels: Vec<_> = labels.into_iter().collect();
                    return if complete {
                        LabelStatus::Known(labels)
                    } else if labels.is_empty() {
                        LabelStatus::Unknown
                    } else {
                        LabelStatus::Partial(labels)
                    };
                }
                self.filesystem_selection_labels(effect, selection, resource.selection)
            }
            // The catalog classifies the stated tree path without observing
            // a host file, as the bridge classifies a Git read's contents.
            SelectionTarget::GitTreePath {
                repository:
                    effinterp_proto::ResourceIdentity::GitRepository {
                        worktree, git_dir, ..
                    },
                path,
            } if !path.is_empty() => worktree
                .as_deref()
                .or(git_dir.as_deref())
                .and_then(|repository| self.git_tree_path_labels(repository, path)),
            SelectionTarget::GitTreePath { .. } => None,
            // A disclosed whole environment holds an environment secret when
            // the observation found a catalogued credential name with a value,
            // and none when every credential probe found it empty or unset.
            SelectionTarget::EnvironmentAll => {
                let mut complete = true;
                let mut probed = false;
                let mut present = false;
                for fact in self.observation.facts() {
                    let (ObservationQuery::Env { name, .. }, ObservationValue::Env { observed }) =
                        (fact.query(), fact.value())
                    else {
                        continue;
                    };
                    if !nah_proto::labels::credential_name::is_credential_name(name) {
                        continue;
                    }
                    match observed {
                        Observed::Ok {
                            value: EnvObservation::Value { text },
                        } => {
                            probed = true;
                            present |= !text.is_empty();
                        }
                        Observed::Ok {
                            value: EnvObservation::Unset,
                        } => probed = true,
                        Observed::Error { .. } => complete = false,
                    }
                }
                (present || probed && complete).then(|| {
                    Self::sensitivity_label_ids(if present {
                        &[nah_proto::labels::Sensitivity::EnvironmentSecret]
                    } else {
                        &[]
                    })
                })
            }
        };
        let added = resource
            .realm
            .is_host()
            .then(|| {
                resource
                    .effect
                    .and_then(|effect| self.git_content_labels(effect))
            })
            .flatten();
        let labels = match (labels, added) {
            (Some(mut named), Some(observed)) => {
                named.extend(observed);
                Some(named)
            }
            (named, observed) => named.or(observed),
        };
        labels.map_or(LabelStatus::Unknown, |labels| {
            LabelStatus::Known(labels.into_iter().collect())
        })
    }
}

/// The sudo execution whose choice between the caller's PATH and sudoers
/// `secure_path` the boundary at `index` leaves open. The engine models each
/// choice as a launch of its own (a tool model edge from that execution), so
/// the boundary hides no effect beyond the ones those launches state.
pub(super) fn sudo_target_choice(plan: &effinterp_proto::Plan, index: usize) -> Option<u32> {
    let boundary = &plan.boundaries[index];
    (boundary.reason == effinterp_proto::BoundaryReason::UNREAD_CONFIG
        && boundary.detail.as_deref() == Some(effinterp_engine::SUDO_TARGET_PATH_BOUNDARY_DETAIL))
    .then(|| plan.boundary_execution(index).map(|node| node.0))
    .flatten()
}
