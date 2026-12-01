//! Working directories live on shell control-flow paths. A walk starts from
//! the directory of the paths that reach it and joins directories only where
//! those paths meet again.

use std::rc::Rc;

use effinterp_proto::{Condition, PathPlatform, ProvenanceRef, ResourceExpr, ResourceIdentity};

use crate::limits::AnalysisLimits;
use crate::paths::{join_cwd, resolve_fs_word_with_cwd_on_platform};
use crate::value::SemanticValue;
use crate::word::Word;

use super::Shell;
use super::lex::ShellSpan;
use super::shell_env::ShellEnv;

impl Shell<'_> {
    /// A fork reuses the conditions that selected its cwd, so a later
    /// command on the same path observes the same writes.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn directory_arm_condition(
        &self,
        builder: &crate::builder::PlanBuilder,
        env: &ShellEnv,
        cwd: &ResourceExpr,
        span: ShellSpan,
        arm: usize,
        arms: usize,
    ) -> Condition {
        env.directory_condition(cwd)
            .filter(|condition| !condition.is_widened())
            .unwrap_or_else(|| {
                self.source_condition(
                    builder,
                    effinterp_proto::ByteSpan {
                        start: span.start,
                        end: span.end,
                    },
                    effinterp_proto::ConditionKind::Dispatch,
                    arm as u32,
                    arms as u32,
                    true,
                    false,
                )
            })
    }
}

impl ShellEnv {
    /// The control paths that can leave the shell in `resource`.
    pub(super) fn directory_condition(&self, resource: &ResourceExpr) -> Option<Condition> {
        let conditions = self
            .directory_choices
            .as_deref()?
            .iter()
            .filter(|choice| choice.directory.resource.as_ref() == Some(resource))
            .map(|choice| choice.condition.as_ref())
            .collect::<Option<Vec<_>>>()?;
        Condition::disjoin(conditions)
    }

    pub(super) fn select_directory_resource(&mut self, resource: ResourceExpr) {
        self.cwd = match &resource {
            ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } => Some(path.clone()),
            _ => None,
        };
        self.runtime_cwd = self.cwd.clone();
        self.cwd_resource = Some(resource);
        self.directory_choices = None;
    }

    /// A direct logical relative directory change maps the paths of a joined
    /// cwd to new paths. Keep their conditions when every source and
    /// destination is accounted for; an incomplete mapping cannot qualify a
    /// destination with a condition.
    pub(super) fn carry_relative_directory_choices(
        &mut self,
        before: &WorkingDirectory,
        target: &str,
        platform: PathPlatform,
    ) {
        let Some(ResourceExpr::Union { alternatives }) = before.resource.as_ref() else {
            return;
        };
        let Some(choices) = before.choices.as_deref() else {
            return;
        };
        if !alternatives.iter().all(|resource| {
            choices
                .iter()
                .any(|choice| choice.directory.resource.as_ref() == Some(resource))
        }) {
            return;
        }
        let Some(destination) = self.cwd_resource.as_ref() else {
            return;
        };
        let destinations = match destination {
            ResourceExpr::Union { alternatives } => alternatives.as_slice(),
            resource => std::slice::from_ref(resource),
        };
        let after = WorkingDirectory::read(self);
        let word = Word::literal(target);
        let mapped: Option<Vec<_>> = choices
            .iter()
            .map(|choice| {
                let prior = &choice.directory;
                let resource = prior.resource.as_ref()?;
                if prior.physical_depth.is_some()
                    || !alternatives.contains(resource)
                    || !matches!(
                        resource,
                        ResourceExpr::Concrete {
                            identity: ResourceIdentity::FsPath { .. }
                        }
                    )
                {
                    return None;
                }
                let resource =
                    resolve_fs_word_with_cwd_on_platform(&word, Some(resource.clone()), platform);
                let ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } = &resource
                else {
                    return None;
                };
                if !destinations.contains(&resource) {
                    return None;
                }
                let mut directory = after.clone();
                directory.path = Some(path.clone());
                directory.resource = Some(resource);
                directory.source = prior.source.as_deref().map(|cwd| join_cwd(cwd, target));
                directory.runtime = prior.runtime.as_deref().map(|cwd| join_cwd(cwd, target));
                directory.choices = None;
                Some(DirectoryChoice {
                    condition: choice.condition.clone(),
                    directory,
                })
            })
            .collect();
        if let Some(mapped) = mapped
            && destinations.iter().all(|resource| {
                mapped
                    .iter()
                    .any(|choice| choice.directory.resource.as_ref() == Some(resource))
            })
        {
            self.directory_choices = Some(mapped.into());
        }
    }

    pub(super) fn restrict_directory(&mut self, condition: &Condition, limits: &AnalysisLimits) {
        if let Some(choices) = &self.directory_choices {
            let compatible = choices
                .iter()
                .filter(|choice| {
                    choice
                        .condition
                        .as_ref()
                        .is_none_or(|path| !path.excludes(condition, &|_| true))
                })
                .cloned()
                .collect::<Vec<_>>();
            if compatible.len() < choices.len()
                && let Some(mut cwd) = compatible
                    .iter()
                    .map(|choice| choice.directory.clone())
                    .reduce(|left, right| left.join(right, limits))
            {
                cwd.choices = Some(compatible.into());
                cwd.restore(self);
            }
        }
    }

    pub(super) fn record_directory_return(&mut self, limits: &AnalysisLimits) {
        let current = WorkingDirectory::read(self);
        self.returned_directory = Some(Box::new(match self.returned_directory.take() {
            Some(previous) => previous.join(current, limits),
            None => current,
        }));
    }

    /// A return ends the current list but leaves its directory in the caller.
    pub(super) fn finish_directory_returns(
        &mut self,
        outer: Option<Box<WorkingDirectory>>,
        returns_to_caller: bool,
        limits: &AnalysisLimits,
    ) {
        if let Some(returned) = std::mem::replace(&mut self.returned_directory, outer) {
            let cwd = if returns_to_caller {
                returned.join(WorkingDirectory::read(self), limits)
            } else {
                *returned
            };
            cwd.restore(self);
            self.directory_outcomes = None;
            self.status = None;
        }
    }
}

/// The entries below the current directory. A push still establishes the
/// top entry when shell options leave the older part of the stack unknown.
#[derive(Clone, Default, PartialEq, Eq)]
pub(super) struct DirectoryStack {
    /// Entry zero is `~1`. Each entry keeps the directory as the shell named it.
    pub(super) entries: Vec<Option<String>>,
    pub(super) tail: StackTail,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum StackTail {
    #[default]
    Complete,
    OptionalLast,
    /// zsh can omit the sole entry only when it is already the cwd.
    OptionalCurrentDirectory,
    Unknown,
}

impl StackTail {
    pub(super) fn last_entry_may_be_absent(self) -> bool {
        matches!(self, Self::OptionalLast | Self::OptionalCurrentDirectory)
    }
}

impl DirectoryStack {
    pub(super) fn unknown() -> Self {
        Self {
            entries: Vec::new(),
            tail: StackTail::Unknown,
        }
    }

    fn join(mut self, other: Self) -> Self {
        if self == other {
            return self;
        }
        if self.tail != StackTail::Unknown && other.tail != StackTail::Unknown {
            if self.entries.is_empty() && other.entries.len() == 1 {
                return Self {
                    entries: other.entries,
                    tail: StackTail::OptionalLast,
                };
            }
            if other.entries.is_empty() && self.entries.len() == 1 || self.entries == other.entries
            {
                self.tail = StackTail::OptionalLast;
                return self;
            }
        }
        let guaranteed = |stack: &Self| {
            stack
                .entries
                .len()
                .saturating_sub(usize::from(stack.tail.last_entry_may_be_absent()))
        };
        let shared = self
            .entries
            .iter()
            .zip(&other.entries)
            .take(guaranteed(&self).min(guaranteed(&other)))
            .take_while(|(left, right)| left == right)
            .count();
        self.entries.truncate(shared);
        self.tail = StackTail::Unknown;
        self
    }
}

/// The directory, its provenance and directory stack along one control path.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct WorkingDirectory {
    path: Option<String>,
    resource: Option<ResourceExpr>,
    provenance: Option<ProvenanceRef>,
    source: Option<String>,
    runtime: Option<String>,
    known: bool,
    captured: bool,
    physical_depth: Option<usize>,
    stack: DirectoryStack,
    pwd_is_cwd: bool,
    choices: Option<Rc<[DirectoryChoice]>>,
}

/// The directory belonging to a specific arm, consulted when later dispatch
/// uses a function, alias, or environment value bound by that same arm.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct DirectoryChoice {
    condition: Option<Condition>,
    directory: WorkingDirectory,
}

impl WorkingDirectory {
    pub(super) fn read(env: &ShellEnv) -> Self {
        Self {
            path: env.cwd.clone(),
            resource: env.cwd_resource.clone(),
            provenance: env.cwd_node,
            source: env.source_cwd.clone(),
            runtime: env.runtime_cwd.clone(),
            known: env.cwd_known,
            captured: env.captured_cwd,
            physical_depth: env.physical_depth,
            stack: env.dir_stack.clone(),
            pwd_is_cwd: env.pwd_is_cwd,
            choices: env.directory_choices.clone(),
        }
    }

    pub(super) fn restore(self, env: &mut ShellEnv) {
        env.cwd = self.path;
        env.cwd_resource = self.resource;
        env.cwd_node = self.provenance;
        env.source_cwd = self.source;
        env.runtime_cwd = self.runtime;
        env.cwd_known = self.known;
        env.captured_cwd = self.captured;
        env.physical_depth = self.physical_depth;
        env.dir_stack = self.stack;
        env.pwd_is_cwd = self.pwd_is_cwd;
        env.directory_choices = self.choices;
    }

    pub(super) fn join(mut self, other: Self, limits: &AnalysisLimits) -> Self {
        if self.choices.is_some() || other.choices.is_some() {
            let mut choices = self.path_choices();
            for choice in other.path_choices() {
                if !choices.contains(&choice) {
                    choices.push(choice);
                }
            }
            // Choices tell paths apart only by the directory each leaves.
            // Where every path leaves the same one, nothing later can observe
            // their conditions, and keeping them would grow every choice's
            // condition with each construct the walk passes.
            let one_directory = choices.split_first().is_some_and(|(first, rest)| {
                rest.iter()
                    .all(|choice| choice.directory == first.directory)
            });
            self.choices = (!one_directory && choices.len() as u64 <= limits.max_value_cardinality)
                .then(|| choices.into());
        }
        if self.resource != other.resource {
            let alternatives = [self.resource, other.resource]
                .into_iter()
                .map(|resource| {
                    resource.unwrap_or_else(|| ResourceExpr::Parameter { name: "cwd".into() })
                })
                .collect();
            self.resource = Some(
                SemanticValue::from(ResourceExpr::Union { alternatives })
                    .canonicalize(limits.value_limits())
                    .lower_resource(),
            );
        }
        if self.path != other.path {
            self.path = None;
        }
        if self.provenance != other.provenance {
            self.provenance = None;
        }
        if self.source != other.source {
            self.source = None;
        }
        if self.runtime != other.runtime {
            self.runtime = None;
        }
        self.known |= other.known;
        self.captured &= other.captured;
        if self.physical_depth != other.physical_depth {
            self.physical_depth = self
                .physical_depth
                .into_iter()
                .chain(other.physical_depth)
                .min();
        }
        self.pwd_is_cwd |= other.pwd_is_cwd;
        self.stack = self.stack.join(other.stack);
        self
    }

    fn path_choices(&self) -> Vec<DirectoryChoice> {
        self.choices.as_deref().map_or_else(
            || {
                vec![DirectoryChoice {
                    condition: None,
                    directory: self.clone(),
                }]
            },
            <[DirectoryChoice]>::to_vec,
        )
    }

    pub(super) fn under(mut self, condition: &Condition) -> Self {
        let mut choices = self.path_choices();
        for choice in &mut choices {
            choice.condition = Condition::compose(choice.condition.iter().chain([condition]));
        }
        self.choices = Some(choices.into());
        self
    }
}

/// The paths left by a list operand, partitioned by the status a following
/// `&&`, `||`, or `if` tests. Commands after the list see both partitions.
#[derive(Clone, Default)]
pub(super) struct DirectoryOutcomes {
    success: Option<WorkingDirectory>,
    failure: Option<WorkingDirectory>,
}

impl DirectoryOutcomes {
    pub(super) fn from_env(env: &ShellEnv) -> Self {
        Self::from_status(env, env.status)
    }

    pub(super) fn from_status(env: &ShellEnv, status: Option<bool>) -> Self {
        let cwd = WorkingDirectory::read(env);
        Self {
            success: (status != Some(false)).then(|| cwd.clone()),
            failure: (status != Some(true)).then_some(cwd),
        }
    }

    pub(super) fn on_status(&self, success: bool) -> Option<&WorkingDirectory> {
        if success {
            self.success.as_ref()
        } else {
            self.failure.as_ref()
        }
    }

    pub(super) fn under(mut self, condition: &Condition) -> Self {
        self.success = self.success.map(|cwd| cwd.under(condition));
        self.failure = self.failure.map(|cwd| cwd.under(condition));
        self
    }

    pub(super) fn status(&self) -> Option<bool> {
        match (&self.success, &self.failure) {
            (Some(_), None) => Some(true),
            (None, Some(_)) => Some(false),
            _ => None,
        }
    }

    pub(super) fn add(&mut self, success: bool, cwd: WorkingDirectory, limits: &AnalysisLimits) {
        let slot = if success {
            &mut self.success
        } else {
            &mut self.failure
        };
        *slot = Some(match slot.take() {
            Some(previous) => previous.join(cwd, limits),
            None => cwd,
        });
    }

    pub(super) fn merge(&mut self, other: Self, limits: &AnalysisLimits) {
        for (status, cwd) in [(true, other.success), (false, other.failure)] {
            if let Some(cwd) = cwd {
                self.add(status, cwd, limits);
            }
        }
    }

    pub(super) fn join(&self, limits: &AnalysisLimits) -> Option<WorkingDirectory> {
        match (&self.success, &self.failure) {
            (Some(success), Some(failure)) => Some(success.clone().join(failure.clone(), limits)),
            (success, failure) => success.as_ref().or(failure.as_ref()).cloned(),
        }
    }
}
