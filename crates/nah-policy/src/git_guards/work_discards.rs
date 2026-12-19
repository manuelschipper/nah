//! Rule matching for lossy Git discards whose scope has no matching shipped
//! guard part.
//!
//! Complements the Git work guard definitions in `git_guards.rs` (and
//! `work/project-delete` / `work/files-delete` in `filesystem_guards/`) so
//! every rule selection and its block reason stay in `nah-policy`.

use std::path::Path;

use nah_proto::ctx::GuardSettings;
use nah_proto::effinterp_proto::{AttrValue, Effect, Plan, ResourceExpr, ResourceIdentity};
use nah_proto::guard_host::{MatchedPart, ShippedGuardMatches, boundary_names_git_pathspec};

use crate::guard_evaluation::ShippedGuards;

/// Each work rule a Git discard falls under, paired with the off-by-default
/// strict sibling that takes the discards it leaves to strict: named paths,
/// pathspec discards, and unknown-target stash drops.
const WORK_DISCARD_STRICT_SIBLINGS: [(&str, &str); 4] = [
    ("work/changes-discard", "work/uncommitted-edits-overwrite"),
    ("work/untracked-clean", "work/untracked-paths-clean"),
    ("work/stash-clear", "work/stash-drop"),
    ("work/project-delete", "work/files-delete"),
];

struct LossyDiscard {
    rule: &'static str,
    whole: bool,
    /// The request selects the repository's top folder, as the work rule's
    /// own part does, even where other words narrow what it reaches.
    root: bool,
    reset: bool,
    hard: bool,
    lands_unknown: bool,
}

fn lossy_discards<'a>(
    plan: &'a Plan,
    pathspecs: &'a [(usize, &'static str)],
    discard_loses_nothing: &'a [bool],
) -> impl Iterator<Item = LossyDiscard> + 'a {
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
                    .any(|boundary| boundary_names_git_pathspec(boundary, effect));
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
            Some(LossyDiscard {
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
        .map(|(_, rule)| LossyDiscard {
            rule,
            whole: false,
            root: false,
            reset: false,
            hard: false,
            lands_unknown: false,
        });
    requested.chain(named)
}

/// Adds matches for lossy Git discards that no part of an enabled rule
/// matched. A work rule covers whole-tree discards other than stash drops,
/// and leaves whole-tree resets to their matched parts unless a hard reset
/// has an unknown landing commit. Its strict sibling covers the rest, named
/// selections among them, except a whole soft reset. Each is switched on its
/// own: a match of a rule that is off neither blocks nor hides a named
/// discard beside it, though a request that selects the top folder stays the
/// work rule's.
pub(crate) fn with_unmatched_git_discards(
    shipped: &ShippedGuards,
    matches: &ShippedGuardMatches,
    plan: &Plan,
    discard_loses_nothing: &[bool],
    settings: &GuardSettings,
) -> ShippedGuardMatches {
    let pathspecs = pathspec_discards(plan);
    let mut kept = matches.clone();
    for discard in lossy_discards(plan, &pathspecs, discard_loses_nothing) {
        let rule = discard.rule;
        let (_, named) = WORK_DISCARD_STRICT_SIBLINGS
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
        if !shipped.is_on(settings, target)
            || [rule, named]
                .into_iter()
                .any(|r| shipped.is_on(settings, r) && kept.matched(r))
            || (discard.root && kept.matched(rule))
        {
            continue;
        }
        let part = shipped
            .definitions()
            .iter()
            .position(|definition| definition.rule == target)
            .expect("a work rule has a part");
        // Block reasons come from the shipped rule definitions. A whole-tree
        // hard reset with an unknown option routes to the strict sibling while
        // keeping its whole-tree work rule's reason; every other match uses
        // the matched target part's own reason.
        let reason = (discard.whole && target != rule).then(|| {
            shipped
                .definitions()
                .iter()
                .find(|definition| definition.rule == rule)
                .expect("a work rule has a part")
                .reason
                .to_owned()
        });
        kept.matched.push(MatchedPart {
            rule: target,
            part,
            reason,
            finding: None,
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
                .any(|boundary| boundary_names_git_pathspec(boundary, effect))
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use nah_proto::ctx::{GuardSettings, RuleSwitch};
    use nah_proto::effinterp_proto::{
        Analysis, AnalysisOutcome, Boundary, BoundaryClass, BoundaryReason, BoundaryScope,
        Causality, Coverage, CoverageClaim, CoverageLevel, Domain, EffectId, ExecutionGraph,
        ExecutionNodeRef, ExecutionRealm, Modality, Operation, ProvenanceRef, RequestAssurance,
        SCHEMA_V2, Subject,
    };

    use super::*;

    fn git_repo(pathspec: Option<&str>) -> ResourceExpr {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::GitRepository {
                worktree: Some(Box::new(ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath {
                        path: "/repo".into(),
                    },
                })),
                git_dir: None,
                pathspec: pathspec.map(|pattern| {
                    Box::new(ResourceExpr::Literal {
                        value: pattern.into(),
                    })
                }),
            },
        }
    }

    fn plan_with(effects: Vec<Effect>, boundaries: Vec<Boundary>) -> Plan {
        Plan {
            schema: SCHEMA_V2.into(),
            subject: Subject::Shell {
                source: "git".into(),
                cwd: Some("/repo".into()),
                context: Default::default(),
            },
            analysis: Analysis {
                engine_version: "test".into(),
                model_set: "test".into(),
                limits: BTreeMap::new(),
                outcome: AnalysisOutcome::Complete,
                command_walk_cuts: Vec::new(),
            },
            effects,
            execution_graph: ExecutionGraph {
                entry: ExecutionNodeRef(0),
                nodes: Vec::new(),
                edges: Vec::new(),
                background_pid_output: None,
                background_waits: Vec::new(),
            },
            provenance: Vec::new(),
            boundaries,
            coverage: Coverage(BTreeMap::new()),
            causality: Causality {
                coverage: CoverageClaim {
                    level: CoverageLevel::Full,
                    gaps: Vec::new(),
                },
                graph: None,
            },
        }
    }

    fn effect(
        operation: &str,
        resource: ResourceExpr,
        attributes: Vec<(&str, AttrValue)>,
        provenance: Vec<ProvenanceRef>,
    ) -> Effect {
        Effect {
            id: EffectId("e0".into()),
            operation: Operation::new(operation),
            resource,
            attributes: attributes.into_iter().map(|(k, v)| (k.into(), v)).collect(),
            modality: Modality::MustOnSuccess,
            request_assurance: RequestAssurance::Exact,
            condition: None,
            realm: ExecutionRealm::Host,
            execution: ExecutionNodeRef(0),
            provenance,
        }
    }

    fn all_rules_on(shipped: &ShippedGuards) -> GuardSettings {
        let mut settings = GuardSettings::default();
        for rule in shipped.rule_ids() {
            settings.set_rule(rule, Some(RuleSwitch::On));
        }
        settings
    }

    #[test]
    fn every_strict_discard_sibling_is_defined_and_off_by_default() {
        let shipped = ShippedGuards::new();
        for (work_rule, strict_rule) in WORK_DISCARD_STRICT_SIBLINGS {
            assert!(
                shipped.definitions().iter().any(|d| d.rule == work_rule),
                "{work_rule} must have a shipped definition"
            );
            assert!(
                shipped.definitions().iter().any(|d| d.rule == strict_rule),
                "{strict_rule} must have a shipped definition"
            );
            assert!(shipped.on_by_default(work_rule), "{work_rule} defaults on");
            assert!(
                !shipped.on_by_default(strict_rule),
                "{strict_rule} defaults off"
            );
        }
    }

    #[test]
    fn unmatched_git_discards_route_to_sibling_rules_with_definition_reasons() {
        let shipped = ShippedGuards::new();
        let defaults = GuardSettings::default();
        let strict = all_rules_on(&shipped);
        let empty = ShippedGuardMatches::default();

        // Whole-tree hard reset with unknown option routes to the strict
        // sibling while retaining `work/changes-discard`'s definition reason.
        let hard_reset = plan_with(
            vec![effect(
                "git.reset_request",
                git_repo(None),
                vec![
                    ("reset_mode", AttrValue::String("hard".into())),
                    ("options_unknown", AttrValue::Bool(true)),
                    ("active", AttrValue::Bool(true)),
                    ("dry_run", AttrValue::Bool(false)),
                ],
                vec![],
            )],
            vec![],
        );
        assert!(
            shipped
                .with_unmatched_git_discards(&empty, &hard_reset, &[false], &defaults)
                .matched
                .is_empty()
        );
        assert!(
            shipped
                .with_unmatched_git_discards(&empty, &hard_reset, &[true], &strict)
                .matched
                .is_empty()
        );
        let matched = shipped.with_unmatched_git_discards(&empty, &hard_reset, &[false], &strict);
        assert_eq!(matched.matched.len(), 1);
        assert_eq!(matched.matched[0].rule, "work/uncommitted-edits-overwrite");
        let whole_reason = shipped
            .definitions()
            .iter()
            .find(|d| d.rule == "work/changes-discard")
            .unwrap()
            .reason;
        assert_eq!(matched.matched[0].reason.as_deref(), Some(whole_reason));

        // Named clean routes to `work/untracked-paths-clean` with its own
        // definition reason (`reason: None`).
        let named_clean = plan_with(
            vec![effect(
                "git.clean_request",
                git_repo(None),
                vec![
                    ("active", AttrValue::Bool(true)),
                    ("dry_run", AttrValue::Bool(false)),
                    ("scope", AttrValue::String("selected".into())),
                    (
                        "selections",
                        AttrValue::List(vec![AttrValue::String("/repo/draft.md".into())]),
                    ),
                ],
                vec![],
            )],
            vec![],
        );
        let matched = shipped.with_unmatched_git_discards(&empty, &named_clean, &[false], &strict);
        assert_eq!(matched.matched.len(), 1);
        assert_eq!(matched.matched[0].rule, "work/untracked-paths-clean");
        assert_eq!(matched.matched[0].reason, None);

        // Pathspec `git rm` discard beside its boundary routes to
        // `work/files-delete` with its own definition reason (`reason: None`).
        let pathspec_rm = plan_with(
            vec![effect(
                "git.worktree_discard",
                git_repo(Some("*.rs")),
                vec![("discard_mode", AttrValue::String("rm".into()))],
                vec![ProvenanceRef(0)],
            )],
            vec![Boundary {
                reason: BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                class: BoundaryClass::Unresolved,
                scope: BoundaryScope::Invocation,
                domains: vec![Domain::new("git")],
                affected_resource: Some(git_repo(None)),
                callee: None,
                provenance: vec![ProvenanceRef(0)],
                limit: None,
                detail: None,
            }],
        );
        let matched = shipped.with_unmatched_git_discards(&empty, &pathspec_rm, &[false], &strict);
        assert_eq!(matched.matched.len(), 1);
        assert_eq!(matched.matched[0].rule, "work/files-delete");
        assert_eq!(matched.matched[0].reason, None);
    }
}
