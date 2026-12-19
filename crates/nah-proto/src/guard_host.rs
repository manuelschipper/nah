//! The contract between the bridge and shipped guard evaluation: the bridge's
//! per-effect host facts that `nah_policy`'s guard evaluation reads, and the
//! typed shipped guard matches it returns to the reducer.

use std::collections::BTreeMap;

use crate::ctx::{AbsolutePath, Platform};
use crate::effects::{CallId, Domain, EffectResource, Reach};
use crate::labels::hidden_characters::HiddenCharacterFinding;
use effinterp_proto::{Bindings, ExecutionNodeRef};

/// One host path a plan effect reaches, as the bridge labeled it.
pub struct ReachedHostPath<'a> {
    pub resource: &'a EffectResource,
    /// The effect selects the path recursively: a subtree selection or an
    /// explicit recursive request.
    pub recursive: bool,
    /// The path of a typed block device, which carries no path labels.
    pub device: Option<&'a str>,
    /// For a recursive delete through wildcard directories, the pattern as
    /// the observed links on its way read it: the path each directory link a
    /// wildcard directory component goes through leads to, followed by the
    /// rest of the pattern, with the scope that owns it. `None` when no
    /// complete listing of the pattern's bound names every link below it, so
    /// a link the walk never reached may lead anywhere. Empty for any other
    /// selection.
    pub linked_readings: Option<Vec<LinkedReading>>,
    /// The observed pattern matches files and takes each matched entry
    /// whole, so a nonrecursive delete or overwrite empties the folder.
    pub matched_entries_taken_whole: bool,
}

/// One reading of a delete's pattern through a directory link
/// (`ReachedHostPath::linked_readings`).
pub struct LinkedReading {
    /// The pattern spelled from where the link leads.
    pub pattern: String,
    pub scope: crate::labels::PathScope,
}

/// A command extracted from the content of a write and planned separately
/// from the writer. Only auto-run config commands carry a display check here.
pub struct WrittenCommandPlan {
    pub plan: effinterp_proto::Plan,
    pub autorun_hidden_characters: Option<bool>,
}

/// The bridge's per-effect host facts for shipped guard evaluation, read from
/// the observation the conversion binds. `effect` is a plan effect index.
pub trait GuardHostFacts {
    /// The engine's execution bindings the matcher evaluates effects under.
    fn matcher_bindings(&self) -> BTreeMap<ExecutionNodeRef, Bindings>;
    fn platform(&self) -> Platform;
    /// The observed directory case rule for a protected path comparison.
    fn path_identity(&self, path: &str) -> crate::labels::lexical_path::PathIdentity;
    fn home(&self) -> &AbsolutePath;
    /// For a plan that deletes a host path, the spellings of temporary and
    /// cache roots the host observed beyond their names: the temporary
    /// directory, `$TMPDIR` or `%TEMP%` on Windows, as the environment spells
    /// it, and the canonical path of it and of each
    /// `labels::temporary_root::named_temporary_roots` entry. Empty when none
    /// was observed.
    fn observed_temporary_roots(&self) -> Vec<&str>;
    /// Whether `target` lies in the project of a call that no Git repository
    /// contains: one of the project directories the runtime reports, or else
    /// the call's working directory, less home, its ancestors, temporary and
    /// cache roots and system folders (`labels::scope::admits_project_directory`).
    /// The target and every folder above it inside that project must be
    /// observed to hold no `.git` marker, and for a reported project that does
    /// not hold the working directory, every folder above that project too,
    /// so another repository stays outside. The search below the target must
    /// also find no `.git` entry, a repository its recursive delete would
    /// take; a search that could not finish passes only a target named for a
    /// folder tools rebuild, such as `node_modules`. False when a Git project
    /// holds the working directory.
    fn lies_in_non_git_project(&self, target: &str) -> bool;
    /// Whether a spelling lies within a candidate non-Git project directory.
    /// This cannot establish project scope: it only prevents an unobserved
    /// spelling from establishing outside-workspace reach.
    fn spells_in_non_git_project_candidate(&self, target: &str) -> bool;
    /// The top levels of the work trees the observed roots find for the
    /// call's working directory: its repository's and, for a linked
    /// worktree, the main one's, whose `.git` directory holds the hooks.
    /// Empty when the roots were not observed or hold no repository.
    fn observed_repository_tops(&self) -> Vec<&str>;
    /// The directory the repository holding the call's working directory
    /// runs its hooks from, as Git resolves it (`core.hooksPath` or the Git
    /// directory's `hooks`), spelled through the working directory's real
    /// path. None when it was not observed: no repository, a variable that
    /// points Git at another one, or Git did not answer.
    fn observed_hook_directory(&self) -> Option<&str>;
    /// The engine's analyses of the commands this write plants in a user
    /// shell profile or an auto-run configuration.
    fn written_command_plans(&self, effect: usize) -> &[WrittenCommandPlan];
    /// The write sets a command-bearing entry in the user's Git config.
    fn writes_git_command(&self, effect: usize) -> bool;
    /// The effect installs a command earlier on PATH or defines it in a shell profile.
    fn shadows_privileged_command(&self, effect: usize) -> bool;
    /// Whether the effect's condition can hold within the invocation: `No`
    /// only when it is proven impossible, `Unknown` when the condition is
    /// incomplete or too large to decide.
    fn condition_reach(&self, effect: usize) -> Reach;
    /// Whether the conditions of the plan causal nodes and edges at these
    /// positions (in `plan.causality.graph`) can all hold in one run: `No`
    /// only when they are proven mutually impossible.
    fn causal_route_reach(&self, nodes: &[usize], edges: &[usize]) -> Reach;
    /// The effect's target has an identified resource kind.
    fn target_identified(&self, effect: usize) -> bool;
    /// The model that planned the effect is trusted to be the program its
    /// call runs, in every domain. The bridge records a refusal as a coverage
    /// gap on the call. Excuse checks only: a danger holds whatever path named
    /// the program, and every excuse that needs the program itself refuses.
    fn model_identity_established(&self, effect: usize) -> bool;
    /// The shell proves that this capture is used only locally, or, when
    /// `header` is true, only locally and in a modeled authentication header.
    fn shell_capture_use(&self, execution: ExecutionNodeRef, header: bool) -> bool;
    /// GitHub CLI's pre-existing configuration establishes the credential
    /// for this host, and the invocation selects no override.
    fn github_cli_configures_host(&self, host: &str) -> bool;
    /// What the effect selects: its own selection, each member of a finite
    /// selection, and the paths a Git discard replaces or removes.
    fn selected_host_paths(&self, effect: usize) -> Vec<ReachedHostPath<'_>>;
    /// The effect selects its resource recursively: a subtree selection or an
    /// explicit recursive request.
    fn selects_recursively(&self, effect: usize) -> bool;
    /// Whether the selection takes every subtree named by its spelling,
    /// including a recursive selection of directory entries alone.
    fn filesystem_selection_covers_subtrees(&self, effect: usize) -> bool;
    /// Where a move's single certified transfer lands.
    fn move_destination(&self, effect: usize) -> Option<ReachedHostPath<'_>>;
    /// The spellings the observation gives a requested path: the path as
    /// requested, resolved, and its real path, sorted and deduplicated. Empty
    /// for a resource that names no observable path.
    fn observed_path_spellings(&self, resource: &effinterp_proto::ResourceExpr) -> Vec<String>;
    /// The secret files the observation shows the Git content selection
    /// at `effect` takes. Empty for
    /// any other effect and for a selection Nah did not observe.
    fn git_selected_paths(&self, effect: usize) -> Vec<String>;
    /// The effect is a Git staging read (`git add`, a commit's `-a` or
    /// pathspecs, a stash), or the file read of one, that takes only
    /// environment files the `HEAD` commit of their repository already
    /// holds, whose observed working copy adds no literal credential
    /// assignment to that commit, and that no earlier step of the call
    /// writes. The change goes where Git already keeps the file's earlier
    /// content. Excuse check: an unread change, or one by a program whose
    /// identity is not established (`model_identity_established`), gets no
    /// excuse.
    fn stages_only_committed_environment_files(&self, effect: usize) -> bool;
    /// The files the call's Git staging selections take that the `HEAD`
    /// commit of their repository holds, as absolute paths
    /// (`ObservationValue::CommittedFiles`). Empty when none is observed.
    fn head_committed_files(&self) -> Vec<String>;
    /// Of `head_committed_files`, the environment files whose observed
    /// working copy adds no literal credential assignment to that commit.
    fn worktree_credential_free_committed_files(&self) -> Vec<String>;
    /// The characters in the root call's command text that make the
    /// operator's display of it differ from what runs, and where each lies
    /// (`EffectCall::hidden_characters`). Empty when it holds none.
    fn command_hidden_characters(&self) -> Vec<HiddenCharacterFinding>;
    /// The call's command or source text, or content it writes, holds the
    /// exact value of a catalogued credential variable that the hook's
    /// environment holds, at least 16 characters long.
    fn call_retypes_credential(&self) -> bool;
    /// The call adds a dependency, by an install or a manifest write, that
    /// the project does not have and that is one slip from a package it has
    /// (`labels::dependency::lookalike`); with `same_version`, one that also
    /// pins the version the project has of that package.
    fn call_adds_lookalike_dependency(&self, same_version: bool) -> bool;
    /// The observation establishes that the Git discard the effect requests
    /// has nothing to lose: no uncommitted change, untracked work or stash
    /// entry where it discards, and nothing else in the invocation that could
    /// put one there. A recursive delete of project paths (`project_delete`)
    /// counts as a discard, judged in a Git project by what Git finds of the
    /// deleted paths, and in a project no Git repository holds lossless only
    /// for folders tools rebuild or paths observed missing that nothing
    /// before it fills. False whenever
    /// that is not established, for a program whose identity is not
    /// (`model_identity_established`), and for startup code, which runs later.
    fn git_discard_loses_nothing(&self, effect: usize) -> bool;
    /// The observation establishes that the Git history rewrite the effect
    /// requests leaves every commit it replaces in the reach of a ref or a
    /// reflog, and nothing else in the invocation could take one out of it.
    /// False whenever that is not established, and for a program whose
    /// identity is not (`model_identity_established`).
    fn git_rewrite_loses_nothing(&self, effect: usize) -> bool;
    /// What the observation establishes the Git discard, stash drop, ref
    /// delete or recursive project delete the effect requests loses:
    /// nothing (`git_discard_loses_nothing`), work it shows there before
    /// the call, or neither. `Unknown` for any other effect, a history
    /// rewrite among them, and for startup code.
    fn git_discard_loss(&self, effect: usize) -> DiscardLoss;
    /// For a recursive delete on this host of paths inside the call's
    /// project, the project and what it deletes there other than output
    /// tools rebuild; `None` for any other effect, for one Nah did not
    /// observe inside the project, and for one that deletes only rebuilt
    /// output.
    /// `git_discard_loses_nothing` answers whether it loses anything.
    fn project_delete(&self, effect: usize) -> Option<ProjectDelete>;
    /// An ordinary recursive search discloses no selected environment
    /// credential file: it prints only the names of the files it matches, or
    /// observed bytes establish that its grep matches none of them.
    /// Unobserved bytes prove nothing.
    fn search_discloses_no_environment_file(&self, effect: usize) -> bool;
    /// The effect reads one host file the observation found missing, and
    /// nothing else the invocation does may put anything there, so the read
    /// discloses nothing. False whenever that is not established, and for
    /// startup code, which runs later.
    fn reads_missing_file(&self, effect: usize) -> bool;
    /// The effect opens a file some listing of the call named, the plan does
    /// not say which, and the names may include Nah's signing key
    /// (`find ~/.nah -type f | xargs cat`).
    fn reads_listed_signing_key(&self, effect: usize) -> bool;
    /// The effect is a literal read-back: it reads one host file that the
    /// call's own script has just written whole from the request's literal
    /// text, after that write succeeded or over a file observed missing, and
    /// nothing else the invocation does may change the file first. The read
    /// discloses only text the request already shows. False whenever that is
    /// not established, and for startup code, which runs later.
    fn reads_back_literal_write(&self, effect: usize) -> bool;
    /// The effect writes one private key file the observation found
    /// missing, and nothing else the invocation does may put anything there
    /// first, so the write creates the key and replaces none. False whenever
    /// that is not established, for any other credential file, whose
    /// creation can point a tool at someone else's account, and for startup
    /// code, which runs later.
    fn creates_missing_key_file(&self, effect: usize) -> bool;
    /// Every target of this recursive delete is observed absent or a regular
    /// file, which a recursive delete removes alone, and the invocation
    /// cannot put pre-existing work where the delete reaches.
    fn deletes_missing_tree(&self, effect: usize) -> bool;
    /// The move's named source is an observed regular file and no other
    /// operation can change its type before the move.
    fn moves_observed_regular_file(&self, effect: usize) -> bool;
    /// This delete takes only output from a clone this call made at a
    /// previously absent destination, or the move renames its Git directory.
    fn removes_fresh_clone_output(&self, effect: usize) -> bool;
    /// This delete takes only a direct entry of a recursive copy this call
    /// made into a staging folder it reset, which was missing at call start,
    /// and the copy's source keeps a real directory of the same name.
    fn removes_fresh_copy_entry(&self, effect: usize) -> bool;
    /// A recursive delete confined to an ignored, untracked build directory
    /// that holds no nested repository or work moved there by the invocation.
    fn deletes_ignored_build_output(&self, effect: usize) -> bool;
    /// The effect is a permission or ownership change that locks nobody out
    /// of what they own: a chmod whose mode leaves the owner's read and write
    /// on every entry it changes and the owner's search on every directory,
    /// or a chown to the observed invoking user. False for any other effect,
    /// whenever that is not established, and for a program whose identity is
    /// not (`model_identity_established`).
    fn permission_change_keeps_owner_access(&self, effect: usize) -> bool;
    /// The effect's concrete target is a path the host observed as a
    /// directory, or as a link to one. False whenever that is not observed.
    fn targets_observed_directory(&self, effect: usize) -> bool;
    /// The invocation itself establishes a directory before applying a mode.
    fn permission_targets_created_directory(&self, effect: usize) -> bool;
    /// An observed member the extraction writes retains executable privilege.
    fn archive_grants_executable_privilege(&self, effect: usize) -> bool;
}

/// What a discard loses ([`GuardHostFacts::git_discard_loss`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiscardLoss {
    /// The observation shows it has nothing to lose.
    Nothing,
    /// The observation shows work where it takes exactly what it names,
    /// before the call, and no step that can run before it may change
    /// that: it loses that work.
    Established,
    /// Neither is established: an observation is missing, the selection is
    /// a pattern, or a step that may run first may change what it takes.
    Unknown,
}

/// A recursive delete of files inside the call's project
/// ([`GuardHostFacts::project_delete`]).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectDelete {
    /// The top level of the Git work tree that holds the deleted paths, or
    /// the folder of a project no Git repository holds.
    pub project: String,
    pub git: bool,
    /// The deleted paths, absolute, as the host resolved them: each named
    /// entry, a link as the link itself, and for a pattern the folder its
    /// literal start names, which holds everything it can select. Output
    /// tools rebuild is left out.
    pub paths: Vec<String>,
}

/// A coverage gap a shipped guard names for a call whose query was
/// indeterminate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShippedGuardGap {
    pub call: CallId,
    pub domain: Domain,
    pub code: &'static str,
}

/// The shipped rule parts that matched in one conversion, the gaps
/// indeterminate parts named, the rules with an indeterminate part, and the
/// rules with a part that needed more matcher work than one evaluation allows.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ShippedGuardMatches {
    /// In evaluation order.
    pub matched: Vec<MatchedPart>,
    /// The `self` rules whose query matched. They block in every mode.
    pub self_rules: Vec<crate::labels::SelfRule>,
    pub gaps: Vec<ShippedGuardGap>,
    /// Rules with a part that matched nothing within the work it was
    /// allowed, by rule ID. Its silence is no evidence of absence, and it
    /// never stops another part from matching.
    pub exceeded: Vec<&'static str>,
    /// Rules with a part that matched nothing and whose query or qualifiers
    /// stayed indeterminate, by rule ID: for one effect, for the effects a
    /// binding clause relates, or for the call itself. What Nah saw neither
    /// shows the rule's operation nor rules it out. Unlike `gaps`, it holds
    /// parts that name no gap too.
    pub indeterminate: Vec<&'static str>,
}

/// One rule part that matched.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MatchedPart {
    /// The part's rule, as its `guard/rule` ID.
    pub rule: &'static str,
    /// The part's position among the shipped rule parts.
    pub part: usize,
    /// The reason when the match calls for another text than the part's own.
    pub reason: Option<String>,
    /// What the rule found that a reader needs even where another rule
    /// leads the block message (`GuardContribution::with_finding`).
    pub finding: Option<String>,
}

impl ShippedGuardMatches {
    /// Whether any part of the rule `rule` matched.
    pub fn matched(&self, rule: &str) -> bool {
        self.matched.iter().any(|part| part.rule == rule)
    }
}

/// Whether `boundary` is the one a git command whose pathspec Nah cannot read
/// as a plain path states beside `effect`, the discard of that pathspec: its
/// arguments are unrecognized, it concerns Git alone, the effect's repository
/// and the words it was found in. Git itself matches such a pathspec when Nah
/// observes what it reaches.
/// Reads only the discard's own boundary, for danger and excuse checks alike.
pub fn boundary_names_git_pathspec(
    boundary: &effinterp_proto::Boundary,
    effect: &effinterp_proto::Effect,
) -> bool {
    use effinterp_proto::{BoundaryReason, ResourceExpr, ResourceIdentity};
    let repository = |resource: &ResourceExpr| match resource {
        ResourceExpr::Concrete {
            identity:
                ResourceIdentity::GitRepository {
                    worktree, git_dir, ..
                },
        } => Some((worktree.clone(), git_dir.clone())),
        _ => None,
    };
    boundary.reason == BoundaryReason::UNRECOGNIZED_ARGUMENTS
        && matches!(&boundary.domains[..], [domain] if domain.0 == "git")
        && !boundary.provenance.is_empty()
        && boundary
            .provenance
            .iter()
            .all(|node| effect.provenance.contains(node))
        && boundary.affected_resource.as_ref().and_then(repository) == repository(&effect.resource)
}
