//! What one conversion tells the shipped guards about the host: the paths each
//! plan effect physically reaches, and the observed facts the guards' host
//! predicates read. Whether a Git discard or history rewrite can lose
//! anything is answered in `git_loss.rs`.
//!
//! Each domain question has its own submodule:
//! - `temporary_folders`: temporary-directory and temporary-root queries and
//!   observed canonical roots.
//! - `installed_programs`: standard Nah install-path observation queries.
//! - `github_cli_hosts`: GitHub CLI host-configuration queries and checks.
//! - `archives`: archive member and landing queries, missing-archive
//!   extraction checks, and archive executable privilege.
//! - `git_repositories`: Git repository, `.git` marker, nested-repository,
//!   and hooks queries, observed roots, and committed-file staging.
//! - `fresh_clone`: deleting or moving output of a fresh `git clone`.
//! - `build_output`: rebuildable and Git-ignored build-output delete checks.
//! - `project_deletes`: non-Git project directories, single-project
//!   recursive deletes, and non-Git folder delete loss checks.
//! - `observed_paths`: path kinds, locations, spellings, link-crossing
//!   readings, whole-folder selections, and observed regular-file moves.
//! - `missing_paths`: missing-file read/key-write preservation and literal
//!   path option gaps.
//! - `search_disclosure`: filename-only and non-disclosing search checks.
//! - `permission_changes`: `chmod`/`chown` owner-access and created-directory
//!   checks.

mod archives;
mod build_output;
mod fresh_clone;
mod git_repositories;
mod github_cli_hosts;
mod installed_programs;
mod missing_paths;
mod observed_paths;
mod permission_changes;
mod project_deletes;
mod search_disclosure;
mod temporary_folders;

use nah_proto::effects;
use nah_proto::guard_host::{DiscardLoss, GuardHostFacts, ProjectDelete, ReachedHostPath};
use nah_proto::labels::hidden_characters::HiddenCharacterFinding;
use nah_proto::observation::Observation;
use std::collections::{BTreeMap, BTreeSet};

use super::git_loss::{
    git_discard_loses_nothing, git_discard_loss_established, git_rewrite_loses_nothing,
};

pub(crate) use archives::extraction_archive_missing;
pub(super) use archives::{
    archive_landing_queries, initial_archive_member_queries, observed_archive_member_queries,
};
#[cfg(test)]
pub(super) use git_repositories::{GIT_MARKER_KEY_PREFIX, NESTED_REPOSITORY_KEY_PREFIX};
pub(super) use git_repositories::{
    RepositoryQueries, cwd_outside_git_projects, git_hooks_query, observed_git_root,
    repository_queries, repository_queries_from_parts,
};
pub(super) use github_cli_hosts::needs_github_cli_hosts;
pub use installed_programs::INSTALLED_PROGRAM_KEY_PREFIX;
pub(super) use installed_programs::installed_program_queries;
pub(super) use missing_paths::literal_path_option_gap;
pub(super) use observed_paths::{identity_path_query, requests_path};
pub(super) use project_deletes::non_git_project_directories;
#[cfg(all(test, unix))]
pub(super) use temporary_folders::TEMPORARY_ROOT_KEY_PREFIX;
pub(super) use temporary_folders::{
    TEMPORARY_DIRECTORY_KEY, temporary_directory_path_query, temporary_directory_query,
    temporary_directory_query_from_effects, temporary_root_queries,
};

/// One host path an effect reaches, before the path catalogs read its labels.
pub(super) struct ReachedResource {
    pub(super) resource: effects::ResourceId,
    pub(super) recursive: bool,
    pub(super) device: Option<nah_proto::ctx::AbsolutePath>,
    /// This reach's pattern, which may be one member of the effect's union.
    pub(super) pattern: Option<effinterp_proto::ResourceExpr>,
}

/// What one plan effect physically reaches on the host. `own` is the effect's
/// own selection `target`, withdrawn when the engine's move does not land in a
/// directory; `selected` adds the members of a finite selection and the paths
/// a Git discard replaces or removes; `destination` is where a move's single
/// certified transfer lands.
pub(super) struct HostReach {
    pub(super) target: effects::ResourceId,
    pub(super) own: Option<ReachedResource>,
    pub(super) selected: Vec<ReachedResource>,
    /// The write paired with a move by its single modeled transfer. Its
    /// landing identity may be conservative, which leaves `destination`
    /// unset but still identifies the move's own write.
    pub(super) move_landing: Option<effects::ResourceId>,
    pub(super) destination: Option<ReachedResource>,
}

/// The bridge's host facts for one conversion's shipped guard evaluation: the
/// reach and graph facts it projected for each plan effect.
pub(super) struct ConversionHostFacts<'a, 'v> {
    pub(super) written_command_plans:
        &'a BTreeMap<usize, Vec<nah_proto::guard_host::WrittenCommandPlan>>,
    pub(super) git_command_writes: &'a BTreeSet<usize>,
    pub(super) privileged_command_shadows: &'a BTreeSet<usize>,
    pub(super) retyped_credential: bool,
    pub(super) staged_secret_paths: &'a BTreeMap<usize, Vec<String>>,
    /// The staging selections that take only environment files `HEAD`
    /// holds, with those files
    /// (`ObservedLabels::staging_only_committed_environment_files`).
    pub(super) committed_environment_staging: &'a BTreeMap<usize, Vec<String>>,
    /// The reads whose target a listing named, where the names may include
    /// Nah's signing key (`listed_key_reads`).
    pub(super) listed_key_reads: &'a BTreeSet<usize>,
    pub(super) lookalike_dependency: super::lookalike_packages::LookalikeDependency,
    /// The plan is startup code, which runs later: what the host holds now,
    /// such as a clean work tree or a file without credentials, cannot
    /// establish what it will hold then.
    pub(super) startup_code: bool,
    pub(super) view: &'a crate::plan_view::PlanView<'v>,
    pub(super) observation: &'a Observation,
    pub(super) effect_facts: &'a [effects::FactId],
    pub(super) reach: &'a [HostReach],
    pub(super) graph: &'a effects::EffectGraph,
    pub(super) project_directories: Vec<nah_proto::ctx::AbsolutePath>,
    pub(super) cwd: &'a str,
}

impl<'a> ConversionHostFacts<'a, '_> {
    fn reached_host_path(&self, reached: &'a ReachedResource) -> ReachedHostPath<'a> {
        ReachedHostPath {
            resource: &self.graph.resources[reached.resource.0 as usize],
            recursive: reached.recursive,
            device: reached.device.as_ref().map(|device| device.as_str()),
            linked_readings: Some(Vec::new()),
            matched_entries_taken_whole: false,
        }
    }
}

impl ConversionHostFacts<'_, '_> {
    /// Whether an excuse may rely on the program whose model states
    /// `effect`: its whole launch chain is exact and its model identity is
    /// established. A named launch (`"$d/rm"`) may be any program of that
    /// name, so it raises dangers but supports no excuse.
    fn excuse_identity_established(&self, effect: usize) -> bool {
        self.effect_program_identified(effect) && self.model_identity_established(effect)
    }

    /// Whether the launch chain of the program that requests `effect` is
    /// exact ([`crate::plan_view::PlanView::execution_identified`]).
    fn effect_program_identified(&self, effect: usize) -> bool {
        self.view
            .execution_identified(self.view.plan().effects[effect].execution)
    }
}

impl GuardHostFacts for ConversionHostFacts<'_, '_> {
    fn archive_grants_executable_privilege(&self, effect: usize) -> bool {
        archives::archive_grants_executable_privilege(self.view, effect)
    }

    fn shell_capture_use(
        &self,
        execution: effinterp_proto::ExecutionNodeRef,
        header: bool,
    ) -> bool {
        use effinterp_engine::ShellCaptureUse;
        effinterp_engine::shell_capture_use(self.view.plan(), execution)
            == Some(if header {
                ShellCaptureUse::Header
            } else {
                ShellCaptureUse::Local
            })
    }

    fn github_cli_configures_host(&self, host: &str) -> bool {
        github_cli_hosts::github_cli_configures_host(
            self.view,
            self.observation,
            self.startup_code,
            host,
        )
    }

    fn written_command_plans(&self, effect: usize) -> &[nah_proto::guard_host::WrittenCommandPlan] {
        self.written_command_plans
            .get(&effect)
            .map_or(&[], Vec::as_slice)
    }

    fn writes_git_command(&self, effect: usize) -> bool {
        self.git_command_writes.contains(&effect)
    }

    fn shadows_privileged_command(&self, effect: usize) -> bool {
        self.privileged_command_shadows.contains(&effect)
    }

    fn matcher_bindings(
        &self,
    ) -> BTreeMap<effinterp_proto::ExecutionNodeRef, effinterp_proto::Bindings> {
        self.view.matcher_bindings()
    }

    fn platform(&self) -> nah_proto::ctx::Platform {
        self.view.authority().platform()
    }

    fn path_identity(&self, path: &str) -> nah_proto::labels::lexical_path::PathIdentity {
        self.view.path_identity(path)
    }

    fn home(&self) -> &nah_proto::ctx::AbsolutePath {
        self.view.authority().home()
    }

    fn observed_temporary_roots(&self) -> Vec<&str> {
        temporary_folders::observed_temporary_roots(
            self.observation,
            self.view.authority().home().as_str(),
            self.platform(),
        )
    }

    fn lies_in_non_git_project(&self, target: &str) -> bool {
        project_deletes::lies_in_non_git_project(
            self.view,
            self.observation,
            &self.project_directories,
            self.cwd,
            target,
        )
    }

    fn spells_in_non_git_project_candidate(&self, target: &str) -> bool {
        project_deletes::spells_in_non_git_project_candidate(
            &self.project_directories,
            self.platform(),
            target,
        )
    }

    fn observed_repository_tops(&self) -> Vec<&str> {
        git_repositories::observed_repository_tops(self.view)
    }

    fn observed_hook_directory(&self) -> Option<&str> {
        git_repositories::observed_hook_directory(self.observation)
    }

    fn condition_reach(&self, effect: usize) -> effects::Reach {
        match &self.graph.facts[self.effect_facts[effect].0 as usize].condition {
            Some(condition) => self
                .graph
                .conditions_compatible(std::slice::from_ref(condition)),
            None => effects::Reach::Yes,
        }
    }

    /// Content flow publishes the causal node at position `i` as occurrence
    /// `i` and the edge at position `j` as relation `j`, each with its
    /// converted condition.
    fn causal_route_reach(&self, nodes: &[usize], edges: &[usize]) -> effects::Reach {
        let conditions = nodes
            .iter()
            .filter_map(|&node| self.graph.occurrences[node].condition.clone())
            .chain(
                edges
                    .iter()
                    .filter_map(|&edge| self.graph.relations[edge].condition.clone()),
            )
            .collect::<Vec<_>>();
        self.graph.conditions_compatible(&conditions)
    }

    fn target_identified(&self, effect: usize) -> bool {
        let resource = &self.graph.resources[self.reach[effect].target.0 as usize];
        resource
            .labels
            .as_ref()
            .is_some_and(|labels| labels.unbounded_archive)
            || resource.identity.kind != effects::ResourceKind::Unknown
                && !matches!(
                    self.view.plan().effects[effect].resource,
                    effinterp_proto::ResourceExpr::Unresolved { .. }
                )
    }

    /// Excuse check: reads only the identity gap of the effect's own
    /// execution. No danger reads it.
    fn model_identity_established(&self, effect: usize) -> bool {
        let call = effects::CallId(self.view.plan().effects[effect].execution.0);
        !self
            .graph
            .gaps
            .iter()
            .any(|gap| gap.call == call && gap.code == super::fact_projection::MODEL_IDENTITY_GAP)
    }

    fn selects_recursively(&self, effect: usize) -> bool {
        observed_paths::effect_selects_recursively(self.view.plan(), effect)
    }

    fn filesystem_selection_covers_subtrees(&self, effect: usize) -> bool {
        let resource = &self.view.plan().effects[effect].resource;
        crate::observation_request::selection_narrowing(resource).is_none_or(|narrowing| {
            narrowing.subset.is_whole()
                && narrowing.excluded_names.is_empty()
                && (narrowing.kinds.is_empty()
                    || narrowing
                        .kinds
                        .contains(&effinterp_proto::FsEntryKind::Directory))
        })
    }

    fn selected_host_paths(&self, effect: usize) -> Vec<ReachedHostPath<'_>> {
        let reach = &self.reach[effect];
        let owner = &self.view.plan().effects[effect];
        reach
            .own
            .iter()
            .chain(&reach.selected)
            .map(|reached| {
                let base = self.reached_host_path(reached);
                let Some(pattern) = &reached.pattern else {
                    return base;
                };
                ReachedHostPath {
                    linked_readings: observed_paths::linked_readings(self.view, owner, pattern),
                    matched_entries_taken_whole: observed_paths::takes_matched_entries_whole(
                        self.view, owner, pattern,
                    ),
                    ..base
                }
            })
            .collect()
    }

    fn move_destination(&self, effect: usize) -> Option<ReachedHostPath<'_>> {
        self.reach[effect]
            .destination
            .as_ref()
            .map(|reached| self.reached_host_path(reached))
    }

    fn observed_path_spellings(&self, resource: &effinterp_proto::ResourceExpr) -> Vec<String> {
        observed_paths::resource_observed_path_spellings(self.view, resource)
    }

    fn git_selected_paths(&self, effect: usize) -> Vec<String> {
        self.staged_secret_paths
            .get(&effect)
            .cloned()
            .unwrap_or_default()
    }

    fn stages_only_committed_environment_files(&self, effect: usize) -> bool {
        self.model_identity_established(effect)
            && git_repositories::stages_only_committed_environment_files(
                self.view,
                self.committed_environment_staging,
                effect,
            )
    }

    fn head_committed_files(&self) -> Vec<String> {
        git_repositories::head_committed_files(self.observation)
    }

    fn worktree_credential_free_committed_files(&self) -> Vec<String> {
        git_repositories::worktree_credential_free_committed_files(self.observation)
    }

    fn command_hidden_characters(&self) -> Vec<HiddenCharacterFinding> {
        self.graph
            .calls
            .iter()
            .flat_map(|call| call.hidden_characters.iter().cloned())
            .collect()
    }

    fn call_retypes_credential(&self) -> bool {
        self.retyped_credential
    }

    fn call_adds_lookalike_dependency(&self, same_version: bool) -> bool {
        if same_version {
            self.lookalike_dependency.same_version
        } else {
            self.lookalike_dependency.name
        }
    }

    // The observation describes the state before the call, including when
    // the discard may run later or repeatedly. An excuse: a named launch
    // (`"$d/git"`) may be any program of that name, so only an identified one
    // loses nothing.
    fn git_discard_loses_nothing(&self, effect: usize) -> bool {
        !self.startup_code
            && self.excuse_identity_established(effect)
            && (git_discard_loses_nothing(self.view, self.observation, effect, |index| {
                self.excuse_identity_established(index)
            }) || project_deletes::folder_delete_loses_nothing(
                self.view,
                self.observation,
                self.project_delete(effect),
                effect,
            ))
    }

    fn git_discard_loss(&self, effect: usize) -> DiscardLoss {
        if self.git_discard_loses_nothing(effect) {
            DiscardLoss::Nothing
        } else if !self.startup_code
            && (git_discard_loss_established(self.view, self.observation, effect)
                || project_deletes::folder_delete_loss_established(
                    self.view,
                    self.observation,
                    self.project_delete(effect),
                    effect,
                ))
        {
            DiscardLoss::Established
        } else {
            DiscardLoss::Unknown
        }
    }

    fn project_delete(&self, effect_index: usize) -> Option<ProjectDelete> {
        project_deletes::project_delete(
            self.view,
            self.observation,
            &self.project_directories,
            self.cwd,
            self.startup_code,
            effect_index,
            || self.selected_host_paths(effect_index),
        )
    }

    /// An excuse, held only for an identified launch, as for discards.
    fn git_rewrite_loses_nothing(&self, effect: usize) -> bool {
        !self.startup_code
            && self.excuse_identity_established(effect)
            && git_rewrite_loses_nothing(self.view, self.observation, effect)
    }

    fn search_discloses_no_environment_file(&self, effect: usize) -> bool {
        search_disclosure::search_discloses_no_environment_file(
            self.view,
            self.observation,
            self.startup_code,
            effect,
            self.graph.resources[self.reach[effect].target.0 as usize]
                .labels
                .as_ref(),
            |index| self.excuse_identity_established(index),
        )
    }

    fn reads_listed_signing_key(&self, effect_index: usize) -> bool {
        self.listed_key_reads.contains(&effect_index)
    }

    fn reads_missing_file(&self, effect_index: usize) -> bool {
        missing_paths::reads_missing_file(self.view, self.startup_code, effect_index, |index| {
            self.excuse_identity_established(index)
        })
    }

    fn reads_back_literal_write(&self, effect_index: usize) -> bool {
        !self.startup_code
            && super::literal_readback::reads_back_literal_write(
                self.view,
                effect_index,
                &|index| self.excuse_identity_established(index),
            )
    }

    fn creates_missing_key_file(&self, effect_index: usize) -> bool {
        let private_key = self
            .graph
            .resources
            .get(self.reach[effect_index].target.0 as usize)
            .and_then(|resource| resource.labels.as_ref())
            .is_some_and(|labels| {
                labels.sensitivity
                    == nah_proto::effects::Knowledge::Known(
                        nah_proto::labels::Sensitivity::KeyMaterial,
                    )
            });
        missing_paths::creates_missing_key_file(
            self.view,
            self.startup_code,
            private_key,
            effect_index,
        )
    }

    fn deletes_missing_tree(&self, effect: usize) -> bool {
        !self.startup_code
            && self.selects_recursively(effect)
            && super::missing_delete::deletes_missing_tree(self.view, effect, |index| {
                self.excuse_identity_established(index)
            })
    }

    fn moves_observed_regular_file(&self, index: usize) -> bool {
        observed_paths::moves_observed_regular_file(
            self.view,
            self.reach,
            self.startup_code,
            index,
            |effect| self.excuse_identity_established(effect),
        )
    }

    fn removes_fresh_copy_entry(&self, index: usize) -> bool {
        !self.startup_code
            && super::fresh_copy::removes_fresh_copy_entry(self.view, index, |effect| {
                self.excuse_identity_established(effect)
            })
    }

    fn deletes_ignored_build_output(&self, index: usize) -> bool {
        build_output::deletes_ignored_build_output(
            self.view,
            self.observation,
            self.startup_code,
            index,
            |effect| self.excuse_identity_established(effect),
        )
    }

    fn removes_fresh_clone_output(&self, index: usize) -> bool {
        fresh_clone::removes_fresh_clone_output(self.view, self.startup_code, index, |effect| {
            self.excuse_identity_established(effect)
        })
    }

    fn permission_change_keeps_owner_access(&self, effect: usize) -> bool {
        self.model_identity_established(effect)
            && permission_changes::permission_change_keeps_owner_access(
                self.view,
                self.observation,
                effect,
            )
    }

    fn targets_observed_directory(&self, effect: usize) -> bool {
        observed_paths::targets_observed_directory(self.view, effect)
    }

    fn permission_targets_created_directory(&self, effect: usize) -> bool {
        permission_changes::permission_targets_created_directory(
            self.view,
            self.startup_code,
            effect,
            |index| self.excuse_identity_established(index),
        )
    }
}
