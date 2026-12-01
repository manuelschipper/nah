//! Guarded evidence of an incomplete evaluation: whether what Nah evaluated
//! of a call it could not finish shows an operation an enabled rule judges.
//! A delegated call whose evaluation failed warns the runtime only when it
//! does ([`warns_delegated_failure`]). The call is delegated either way, so a
//! warning with no such evidence carries no decision and only drowns out the
//! blocks. The decision log records the call and its reason in both cases;
//! a call it could not record warns anyway, without an ID
//! (`DecideOutcome::warns_delegated_failure` in `dispatch.rs`).

use nah_proto::ctx::Ctx;
use nah_proto::effinterp_proto::ResourcePattern;
use nah_proto::effinterp_proto::{AttrValue, Effect, Plan, ResourceExpr, ResourceIdentity};
use nah_proto::guard_host::ShippedGuardMatches;
use nah_proto::labels::Sensitivity;
use nah_proto::labels::credential_name::is_credential_shaped_name;
use nah_proto::labels::sensitivity::{sensitivity, tree_holds_credentials};

use super::DecisionResult;

/// Whether a delegate whose evaluation failed warns the runtime: what Nah
/// evaluated shows guarded evidence, or Nah's own state failed (its context,
/// `built-ins.json`, or the runtime's self-protection), which no evidence
/// read under it can stand for.
pub(super) fn warns_delegated_failure(result: &DecisionResult) -> bool {
    result.evaluation_failed()
        && (result.guarded_evidence
            || result.failures().iter().any(|failure| {
                matches!(
                    failure.component(),
                    "pipeline" | "built-ins.json" | "runtime-self-protection"
                )
            }))
}

/// Whether the evaluated part of a call shows an operation an enabled rule
/// judges. Under an all-paused nap no rule runs, and with no plan Nah
/// evaluated nothing, so neither shows any. Otherwise it counts:
///
/// - when the shipped guards ran (`guard_matches`), any part of an enabled
///   rule that matched, any enabled rule whose matcher work ran out, and any
///   enabled rule whose query stayed indeterminate: their silence is no
///   evidence of absence;
/// - a command walk the engine cut, whose unread text may hold anything,
///   even with every rule off, so the split-command advice stays;
/// - any host effect of the plan an enabled rule's selectors name, except a
///   read, which counts only where it reaches a secret by its own path
///   ([`read_reaches_secret`]), and a launch, which counts only where a
///   boundary leaves what it runs in doubt ([`launch_in_doubt`]), since the
///   effects of a modeled program whose input Nah read are the plan's own.
///
/// So a recursive read of a project that ran out of time before its
/// descendants were labeled shows none, and a recursive delete shows one.
pub(super) fn shows_guarded_evidence(
    plan: Option<&Plan>,
    guard_matches: Option<&ShippedGuardMatches>,
    ctx: &Ctx,
    mode: nah_policy::EnforcementMode,
) -> bool {
    if mode == nah_policy::EnforcementMode::AllPaused {
        return false;
    }
    let on = |rule: &str| crate::catalog::is_on(ctx.guard_settings(), rule);
    if guard_matches.is_some_and(|matches| {
        matches.matched.iter().any(|part| on(part.rule))
            || matches.exceeded.iter().any(|rule| on(rule))
            || matches.indeterminate.iter().any(|rule| on(rule))
    }) {
        return true;
    }
    let shipped = crate::catalog::shipped_guards();
    let Some(plan) = plan else {
        return false;
    };
    // The text a command walk cut left unread is evaluated by no rule, on or
    // off, and splitting the command is advice the agent can act on.
    if !plan.analysis.command_walk_cuts.is_empty() {
        return true;
    }
    if !shipped.rule_ids().iter().any(|rule| on(rule)) {
        return false;
    }
    plan.effects.iter().any(|effect| {
        effect.realm.is_host()
            && match effect.operation.as_str() {
                "process.exec" | "process.code_execution" => launch_in_doubt(plan, effect),
                operation if !shipped.rule_selects_operation(operation, &on) => false,
                "filesystem.read" | "git.read" | "environment.read" => {
                    read_reaches_secret(effect, ctx)
                }
                _ => true,
            }
    })
}

/// A launch is in doubt where a boundary of process coverage doubts its
/// execution (`Plan::boundary_doubts_execution`): an unmodeled program, an
/// input it runs that Nah did not read, or a limit that may stand for any of
/// it. A dataflow limit leaves what the launch runs stated.
fn launch_in_doubt(plan: &Plan, effect: &Effect) -> bool {
    plan.boundaries.iter().enumerate().any(|(index, boundary)| {
        boundary.domains.iter().any(|domain| domain.0 == "process")
            && plan.boundary_doubts_execution(index, effect.execution)
    })
}

/// A read reaches a secret by its own target: a path labeled an environment
/// file, a credential or key material, a recursive read of a folder that
/// holds credentials (a home folder or one of its credential folders), a
/// variable whose name says it holds a credential, or variables selected by
/// pattern. A recursive read of a
/// project is not one until its descendants are labeled.
fn read_reaches_secret(effect: &Effect, ctx: &Ctx) -> bool {
    let recursive = effect.attributes.get("recursive") == Some(&AttrValue::Bool(true));
    let secret_path = |path: &str, pattern: bool| {
        nah_proto::ctx::AbsolutePath::new(ctx.platform(), path).is_ok_and(|target| {
            matches!(
                sensitivity(path, &target, ctx.home(), ctx.platform(), pattern),
                Sensitivity::EnvironmentSecret
                    | Sensitivity::CredentialSecret
                    | Sensitivity::KeyMaterial
            )
        }) || recursive && tree_holds_credentials(path, ctx.home(), ctx.platform())
    };
    let spelled = match effect.attributes.get("spelled_path") {
        Some(AttrValue::String(path)) => secret_path(path, false),
        _ => false,
    };
    spelled || resource_reaches_secret(&effect.resource, &secret_path)
}

fn resource_reaches_secret(
    resource: &ResourceExpr,
    secret_path: &dyn Fn(&str, bool) -> bool,
) -> bool {
    match resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => secret_path(path, false),
        ResourceExpr::Concrete {
            identity: ResourceIdentity::EnvironmentVariable { name },
        } => is_credential_shaped_name(name),
        ResourceExpr::Pattern {
            pattern: ResourcePattern::FsPath { glob, .. },
        } => secret_path(glob, true),
        // A selection of variables by pattern, such as the whole environment
        // `env` prints, may hold a credential.
        ResourceExpr::Pattern {
            pattern: ResourcePattern::EnvironmentVariable { .. },
        } => true,
        ResourceExpr::Union { alternatives } => alternatives
            .iter()
            .any(|alternative| resource_reaches_secret(alternative, secret_path)),
        _ => false,
    }
}
