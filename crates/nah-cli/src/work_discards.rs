//! Rule matching for Git discards whose scope has no matching shipped part.

use std::path::Path;

use nah_proto::effinterp_proto::{AttrValue, Effect, Plan, ResourceExpr, ResourceIdentity};
use nah_proto::guard_host::{MatchedPart, ShippedGuardMatches};

/// Each work rule a discard falls under, with the rule, off by default,
/// that takes the discards it leaves to strict: named paths, and every stash
/// drop.
const NAMED: [(&str, &str); 4] = [
    ("work/changes-discard", "work/uncommitted-edits-overwrite"),
    ("work/untracked-clean", "work/untracked-paths-clean"),
    ("work/stash-clear", "work/stash-drop"),
    ("work/project-delete", "work/files-delete"),
];

/// The reason of a discard of `rule`, matched under `target`.
fn unmatched_reason(rule: &str, target: &str, whole: bool) -> &'static str {
    match (rule, whole) {
        ("work/changes-discard", true) => {
            "this would discard the project's uncommitted changes. Git cannot bring back changes that were never staged"
        }
        ("work/changes-discard", false) => {
            "this would discard uncommitted changes to the files it names. Git cannot bring back changes that were never staged"
        }
        ("work/untracked-clean", true) => {
            "this would delete untracked files across the project. Git cannot bring them back"
        }
        ("work/untracked-clean", false) => {
            "this would delete the untracked files it names. Git cannot bring them back"
        }
        ("work/stash-clear", _) => {
            "this would drop stash entries. Git cannot bring back an entry no other ref keeps"
        }
        _ => crate::catalog::shipped_guards()
            .definitions()
            .iter()
            .find(|definition| definition.rule == target)
            .map_or("", |definition| definition.reason),
    }
}

struct Lossy {
    rule: &'static str,
    whole: bool,
    /// The request selects the repository's top folder, as the work rule's
    /// own part does, even where other words narrow what it reaches.
    root: bool,
    reset: bool,
    hard: bool,
    lands_unknown: bool,
}

fn lossy<'a>(
    plan: &'a Plan,
    pathspecs: &'a [(usize, &'static str)],
    discard_loses_nothing: &'a [bool],
) -> impl Iterator<Item = Lossy> + 'a {
    let requested = plan
        .effects
        .iter()
        .zip(discard_loses_nothing)
        .filter(|(_, discard_loses_nothing)| !**discard_loses_nothing)
        .filter_map(|(effect, _)| {
            let attribute = |name: &str| effect.attributes.get(name);
            let reset = effect.operation.as_str() == "git.reset_request";
            let hard = reset
                && attribute("reset_mode") == Some(&AttrValue::String("hard".to_owned()))
                && attribute("options_unknown") == Some(&AttrValue::Bool(true));
            // An unknown revision has its own boundary. Unknown options may
            // instead alter what a reset would discard.
            let lands_unknown = hard
                && attribute("target_complete") == Some(&AttrValue::Bool(false))
                && plan
                    .boundaries
                    .iter()
                    .any(|boundary| nah_effinterp::names_pathspec(boundary, effect));
            let (rule, whole) = match discard_scope(effect) {
                Some(Some(scope)) => scope,
                Some(None) => return None,
                None => {
                    let rule = match (effect.operation.as_str(), attribute("discard_mode")) {
                        ("git.clean_request", _) => "work/untracked-clean",
                        ("git.reset_request", _) => "work/changes-discard",
                        ("git.worktree_discard_request", Some(AttrValue::String(mode)))
                            if matches!(mode.as_str(), "checkout" | "restore" | "switch") =>
                        {
                            "work/changes-discard"
                        }
                        _ => return None,
                    };
                    let whole = attribute("selects_top") == Some(&AttrValue::Bool(true))
                        || attribute("scope") != Some(&AttrValue::String("selected".into()));
                    (rule, whole)
                }
            };
            Some(Lossy {
                rule,
                whole,
                root: selects_root(effect),
                reset,
                hard,
                lands_unknown,
            })
        });
    let named = pathspecs
        .iter()
        .filter(|(index, _)| !discard_loses_nothing.get(*index).copied().unwrap_or(false))
        .map(|(_, rule)| Lossy {
            rule,
            whole: false,
            root: false,
            reset: false,
            hard: false,
            lands_unknown: false,
        });
    requested.chain(named)
}

/// Add a part for a lossy discard that no part of a rule that is `on`
/// matched. A work rule covers whole-tree discards other than stash drops,
/// and leaves whole-tree resets to their matched parts unless a hard reset
/// has an unknown landing commit. Its named sibling covers the rest, named
/// selections among them, except a whole soft reset. Each is switched on its
/// own: a match of a rule that is off neither blocks nor hides a named
/// discard beside it, though a request that selects the top folder stays the
/// work rule's.
pub(crate) fn with_unmatched(
    matches: &ShippedGuardMatches,
    plan: &Plan,
    discard_loses_nothing: &[bool],
    on: &dyn Fn(&str) -> bool,
) -> ShippedGuardMatches {
    let pathspecs = pathspec_discards(plan);
    let mut kept = matches.clone();
    for discard in lossy(plan, &pathspecs, discard_loses_nothing) {
        let rule = discard.rule;
        let (_, named) = NAMED
            .into_iter()
            .find(|(base, _)| *base == rule)
            .expect("every discard falls under a work rule");
        let tree = discard.whole && (!discard.reset || discard.lands_unknown);
        let target = if tree {
            rule
        } else if !(discard.whole && discard.reset && !discard.hard) {
            named
        } else {
            continue;
        };
        if !on(target)
            || [rule, named].into_iter().any(|r| on(r) && kept.matched(r))
            || (discard.root && kept.matched(rule))
        {
            continue;
        }
        let part = crate::catalog::shipped_guards()
            .definitions()
            .iter()
            .position(|definition| definition.rule == target)
            .expect("a work rule has a part");
        kept.matched.push(MatchedPart {
            rule: target,
            part,
            reason: Some(unmatched_reason(rule, target, discard.whole).to_owned()),
        });
    }
    kept
}

/// The rule and whole-tree scope of an active discard request. An unknown
/// scope leaves the caller to use the request's own selection attributes.
fn discard_scope(effect: &Effect) -> Option<Option<(&'static str, bool)>> {
    let attribute = |name: &str| effect.attributes.get(name);
    let flag = |name: &str| matches!(attribute(name), Some(AttrValue::Bool(true)));
    let text = |name: &str| match attribute(name) {
        Some(AttrValue::String(value)) => Some(value.as_str()),
        _ => None,
    };
    let (rule, stash) = match effect.operation.as_str() {
        "git.reset_request"
            if matches!(text("reset_mode"), Some("hard" | "merge" | "keep"))
                && text("scope") != Some("selected") =>
        {
            ("work/changes-discard", false)
        }
        "git.worktree_discard_request" => match text("discard_mode") {
            Some("checkout" | "restore" | "switch") => ("work/changes-discard", false),
            Some(_) => return None,
            None => return Some(None),
        },
        "git.clean_request" => ("work/untracked-clean", false),
        "git.recovery_destroy_request"
            if flag("stash")
                && text("scope") == Some("selected")
                && attribute("target_complete") != Some(&AttrValue::Bool(true)) =>
        {
            ("work/stash-clear", true)
        }
        _ => return Some(None),
    };
    if flag("dry_run") || !flag("active") {
        return Some(None);
    }
    let (directory, false) = repository_worktree(&effect.resource)? else {
        return None;
    };
    let whole = match attribute("selections") {
        _ if stash => false,
        _ if flag("selects_top") => true,
        Some(AttrValue::List(paths)) => {
            if !paths
                .iter()
                .all(|path| matches!(path, AttrValue::String(_)))
            {
                return None;
            }
            effect.operation.as_str() != "git.reset_request"
                && attribute("discovers_from_worktree") == Some(&AttrValue::Bool(false))
                && paths.iter().all(
                    |path| matches!(path, AttrValue::String(path) if Path::new(path) == directory),
                )
        }
        Some(_) => return None,
        None if text("scope") == Some("selected") => return None,
        None => true,
    };
    Some(Some((rule, whole)))
}

/// Whether a discard request selects its repository's top folder.
fn selects_root(effect: &Effect) -> bool {
    if effect.attributes.get("selects_top") == Some(&AttrValue::Bool(true)) {
        return true;
    }
    let (Some((directory, _)), Some(AttrValue::List(paths))) = (
        repository_worktree(&effect.resource),
        effect.attributes.get("selections"),
    ) else {
        return false;
    };
    paths
        .iter()
        .any(|path| matches!(path, AttrValue::String(path) if Path::new(path) == directory))
}

fn valid_pathspec_options(effect: &Effect) -> bool {
    // Unknown options still describe a possible discard, which strict checks.
    if effect.attributes.get("pathspec_options_unknown") == Some(&AttrValue::Bool(true)) {
        return true;
    }
    match effect.attributes.get("pathspec_options") {
        None => true,
        Some(AttrValue::List(options)) => options
            .iter()
            .all(|option| matches!(option, AttrValue::String(_))),
        Some(_) => false,
    }
}

/// Commands whose pathspecs are unknown state no request. Keep the first
/// discard effect beside a boundary for each such execution.
fn pathspec_discards(plan: &Plan) -> Vec<(usize, &'static str)> {
    let requested = plan
        .effects
        .iter()
        .filter(|effect| effect.operation.as_str().ends_with("_request"))
        .map(|effect| effect.execution)
        .collect::<Vec<_>>();
    let mut found: Vec<(usize, &'static str)> = Vec::new();
    for (index, effect) in plan.effects.iter().enumerate() {
        if effect.operation.as_str() != "git.worktree_discard"
            || requested.contains(&effect.execution)
            || found
                .iter()
                .any(|(first, _)| plan.effects[*first].execution == effect.execution)
            || !plan
                .boundaries
                .iter()
                .any(|boundary| nah_effinterp::names_pathspec(boundary, effect))
        {
            continue;
        }
        let flag = |name: &str| matches!(effect.attributes.get(name), Some(AttrValue::Bool(true)));
        let rule = match effect.attributes.get("discard_mode") {
            Some(AttrValue::String(mode)) if mode == "checkout" || mode == "restore" => {
                "work/changes-discard"
            }
            Some(AttrValue::String(mode)) if mode == "clean" && !flag("dry_run") => {
                "work/untracked-clean"
            }
            Some(AttrValue::String(mode)) if mode == "rm" => "work/project-delete",
            _ => continue,
        };
        if matches!(repository_worktree(&effect.resource), Some((_, true)))
            && valid_pathspec_options(effect)
        {
            found.push((index, rule));
        }
    }
    found
}

/// A concrete work tree with its default Git directory, and whether the
/// repository expression limits it by a pathspec.
fn repository_worktree(resource: &ResourceExpr) -> Option<(&Path, bool)> {
    let ResourceExpr::Concrete {
        identity:
            ResourceIdentity::GitRepository {
                worktree: Some(worktree),
                git_dir: None,
                pathspec,
            },
    } = resource
    else {
        return None;
    };
    match worktree.as_ref() {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } if path.starts_with('/') => Some((Path::new(path), pathspec.is_some())),
        _ => None,
    }
}
