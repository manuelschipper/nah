use effinterp_proto::ResourceExpr;

use super::PlanBuilder;

/// One setting a `git config` invocation wrote.
#[derive(Clone)]
pub(crate) struct GitConfigWrite {
    /// The configuration file written.
    pub(crate) scope: GitConfigScope,
    /// The repository whose own configuration file was written; `None` for
    /// the system and global files every repository reads, and for a write
    /// redirected to a file any reader may include or select.
    pub(crate) repository: Option<ResourceExpr>,
    /// The key, or `None` when the invocation's key is not statically known.
    pub(crate) key: Option<String>,
    /// The value, or `None` when it is not statically known or was unset.
    pub(crate) value: Option<String>,
    /// The innermost foreach call the write ran in, which binds any
    /// `<git_submodule>` in `repository`.
    pub(crate) binding: Option<usize>,
    /// The pipeline stages the write ran in, outermost first.
    pub(crate) pipeline_stages: Vec<usize>,
}

/// One `git submodule foreach` call: its command runs in each submodule of
/// `superproject`, whose own `<git_submodule>` is bound by `parent`.
pub(crate) struct GitForeachBinding {
    pub(crate) superproject: ResourceExpr,
    pub(crate) parent: Option<usize>,
}

/// git-config(1)'s files, in the order git reads them: a later file
/// overrides an earlier one whatever order they were written in.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum GitConfigScope {
    System,
    Global,
    Local,
    Worktree,
}

impl PlanBuilder {
    /// Record host Git config writes with their pipeline stage and submodule binding.
    pub(crate) fn record_git_config_write(
        &mut self,
        scope: GitConfigScope,
        repository: Option<ResourceExpr>,
        key: Option<String>,
        value: Option<String>,
    ) {
        if self.is_host_realm() {
            self.git_config_writes.push(GitConfigWrite {
                scope,
                repository,
                key,
                value,
                binding: self.git_foreach_binding(),
                pipeline_stages: self.pipeline_stages.clone(),
            });
        }
    }

    /// Enter the command of a `submodule foreach` call over `superproject`.
    pub(crate) fn push_git_foreach(&mut self, superproject: ResourceExpr) {
        let parent = self.git_foreach_binding();
        self.git_foreach_bindings.push(GitForeachBinding {
            superproject,
            parent,
        });
        self.git_foreach_stack
            .push(self.git_foreach_bindings.len() - 1);
    }

    pub(crate) fn pop_git_foreach(&mut self) {
        self.git_foreach_stack.pop();
    }

    /// The innermost foreach call whose command is being walked.
    pub(crate) fn git_foreach_binding(&self) -> Option<usize> {
        self.git_foreach_stack.last().copied()
    }

    pub(crate) fn git_foreach(&self, binding: usize) -> &GitForeachBinding {
        &self.git_foreach_bindings[binding]
    }

    /// How many `git config` writes have been recorded.
    pub(crate) fn git_config_write_count(&self) -> usize {
        self.git_config_writes.len()
    }

    /// The `git config` writes recorded from index `start` on.
    pub(crate) fn git_config_writes_from(&self, start: usize) -> Vec<GitConfigWrite> {
        self.git_config_writes[start..].to_vec()
    }

    /// Host `git config` writes made earlier in this subject, oldest first,
    /// then those the enclosing unordered regions may make concurrently,
    /// less those of the pipeline stage being walked.
    pub(crate) fn git_config_writes(&self) -> impl Iterator<Item = &GitConfigWrite> {
        let host = self.is_host_realm();
        let carried = self
            .git_config_hazards
            .iter()
            .filter(|(stage, _)| {
                stage.is_none_or(|(depth, position)| {
                    self.pipeline_stages.get(depth) != Some(&position)
                })
            })
            .map(|(_, write)| write);
        self.git_config_writes
            .iter()
            .chain(carried)
            .filter(move |_| host)
    }
}
