//! Select known content that a future Git invocation can take as a hook.

use effinterp_proto::{AttrValue, Effect, ResourceExpr, ResourceIdentity};
use nah_proto::ctx::AbsolutePath;
use nah_proto::labels::lexical_path::{
    fold_path_spelling, join_lexical_path, lexically_contains, lexically_normalized, same_path,
};
use nah_proto::observation::{Observation, ObservationValue, Observed, RootKind};

use super::git_content_selection::finishes_before;
use super::guard_host_facts::observed_git_root;
use super::startup_code::{StartupCode, StartupProgram};
use crate::plan_view::PlanView;

// Hooks Git runs at the root of a non-bare worktree. Receive-side hooks run
// in the Git directory and need different cwd and repository evidence.
fn worktree_hook(name: &str) -> bool {
    matches!(
        name,
        "applypatch-msg"
            | "pre-applypatch"
            | "post-applypatch"
            | "pre-commit"
            | "pre-merge-commit"
            | "prepare-commit-msg"
            | "commit-msg"
            | "post-commit"
            | "pre-rebase"
            | "post-checkout"
            | "post-merge"
            | "pre-push"
            | "pre-auto-gc"
            | "post-rewrite"
            | "post-index-change"
            | "reference-transaction"
    )
}

pub(super) fn written_hooks(
    view: &PlanView<'_>,
    observation: &Observation,
    invocation_cwd: &str,
    level: u64,
    from_request: bool,
) -> Vec<StartupCode> {
    let plan = view.plan();
    if !plan.effects.iter().any(|effect| {
        effect.realm.is_host()
            && (effect.attributes.contains_key("written_content")
                || effect.attributes.contains_key("resulting_content"))
    }) {
        return Vec::new();
    }
    let authority = view.authority();
    let platform = authority.platform();
    let Some(cwd) = observation
        .facts()
        .iter()
        .find_map(|fact| match fact.value() {
            ObservationValue::Cwd {
                observed: Observed::Ok { value },
            } => Some(value.as_str()),
            _ => None,
        })
    else {
        return Vec::new();
    };
    let Some(root) = authority
        .observed_roots()
        .iter()
        .filter(|root| {
            root.kind() == RootKind::Project
                && lexically_contains(root.path().as_str(), cwd, platform)
        })
        .max_by_key(|root| root.path().as_str().len())
        .map(|root| root.path().as_str())
    else {
        return Vec::new();
    };

    let config_writes: Vec<_> = view
        .effects_exact("git.config_write")
        .filter(|effect| {
            effect.realm.is_host()
                && (is_true(effect, "config_hooks_path")
                    || effect.attributes.get("config_key_known") == Some(&AttrValue::Bool(false)))
                && observed_git_root(view, observation, invocation_cwd, effect)
                    .is_none_or(|repo| same_path(&repo, root, platform))
        })
        .collect();
    let (dir, config) = if let Some((last, earlier)) = config_writes.split_last() {
        // Ordering can replace an earlier value in the same local file.
        // Other scopes and unordered writes leave the final setting unknown.
        let writes_local_config = |effect: &Effect| match effect.attributes.get("config_hooks_file")
        {
            Some(AttrValue::String(file)) => same_path(
                file,
                &join_lexical_path(root, ".git/config", platform),
                platform,
            ),
            _ => {
                is_true(effect, "discovers_from_worktree")
                    && observed_git_root(view, observation, invocation_cwd, effect)
                        .is_some_and(|repo| same_path(&repo, root, platform))
            }
        };
        if !(is_true(last, "config_hooks_path_set")
            || last.attributes.contains_key("config_hooks_file"))
            || !writes_local_config(last)
            || !earlier
                .iter()
                .all(|effect| writes_local_config(effect) && finishes_before(plan, effect, last))
        {
            return Vec::new();
        }
        let Some(AttrValue::String(path)) = last.attributes.get("config_value") else {
            return Vec::new();
        };
        let spelling = fold_path_spelling(path, platform);
        if path.is_empty()
            || path.starts_with(['~', '%'])
            || spelling.split('/').any(|part| part == "..")
        {
            return Vec::new();
        }
        let dir = AbsolutePath::new(platform, path)
            .map(|absolute| absolute.as_str().to_owned())
            .unwrap_or_else(|_| join_lexical_path(root, path, platform));
        (lexically_normalized(&dir, platform), Some(*last))
    } else {
        let Some(dir) = observation
            .facts()
            .iter()
            .find_map(|fact| match fact.value() {
                ObservationValue::GitHooks {
                    observed: Observed::Ok { value },
                } => Some(value),
                _ => None,
            })
        else {
            return Vec::new();
        };
        (dir.as_str().to_owned(), None)
    };

    plan.effects
        .iter()
        .filter_map(|effect| {
            if !effect.realm.is_host()
                || !matches!(
                    effect.operation.as_str(),
                    "filesystem.write" | "filesystem.create"
                )
                || config.is_some_and(|config| {
                    !finishes_before(plan, config, effect) && !finishes_before(plan, effect, config)
                })
            {
                return None;
            }
            // Git may run the appended code even when the existing prefix is unknown.
            let content = effect.attributes.get("resulting_content").or_else(|| {
                (is_true(effect, "written_content_complete")
                    || is_true(effect, "truncate")
                    || is_true(effect, "append")
                    || effect.operation.as_str() == "filesystem.create")
                    .then(|| effect.attributes.get("written_content"))
                    .flatten()
            });
            let Some(AttrValue::String(content)) = content else {
                return None;
            };
            let ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            } = &effect.resource
            else {
                return None;
            };
            let names = [Some(path.as_str()), crate::annotate::spelled_path(effect)];
            if !names.into_iter().flatten().any(|path| {
                let identity = view.path_identity(path);
                let folded = fold_path_spelling(path, identity);
                folded.rsplit_once('/').is_some_and(|(parent, name)| {
                    let parent = if parent.is_empty() { "/" } else { parent };
                    same_path(parent, &dir, identity) && worktree_hook(name)
                })
            }) {
                return None;
            }
            // The file may already be executable or be made executable
            // later. Checking its source does not mark the hook as launched.
            let (subject, _, _) = effinterp_engine::executable_subject(content, Some(root), true)?;
            Some(StartupCode {
                program: StartupProgram::GitHook(Box::new(subject)),
                from_git_hook: false,
                written_from_request: from_request
                    && is_true(effect, "written_from_subject")
                    && matches!(effect.attributes.get("written_content"),
                        Some(AttrValue::String(written)) if written == content),
                level,
                source_writes: None,
            })
        })
        .collect()
}

fn is_true(effect: &Effect, attribute: &str) -> bool {
    effect.attributes.get(attribute) == Some(&AttrValue::Bool(true))
}
