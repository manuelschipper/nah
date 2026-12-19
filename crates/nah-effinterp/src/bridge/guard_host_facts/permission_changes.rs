//! Host facts for permission and ownership changes (`chmod`, `chown`) and
//! whether they target directories created earlier in the same call.

use nah_proto::labels::lexically_contains;
use nah_proto::observation::{Observation, ObservationValue, Observed, PathKind};

use super::observed_paths::observed_target_kind;
use crate::bridge::git_loss::invocation_adds_no_discarded_work;
use crate::bridge::shell_order::runs_after_command;
use crate::plan_view::PlanView;

/// Whether the `filesystem.metadata` effect at `effect` is a `chmod` that
/// keeps owner access (accounting for directory execute bit when it may
/// select a directory) or a `chown` to the observed calling user/uid.
pub(super) fn permission_change_keeps_owner_access(
    view: &PlanView<'_>,
    observation: &Observation,
    effect: usize,
) -> bool {
    use effinterp_proto::AttrValue;
    use nah_proto::labels::permission_mode::{chmod_keeps_owner_access, chown_user};
    let effect = &view.plan().effects[effect];
    let text = |name| match effect.attributes.get(name) {
        Some(AttrValue::String(value)) => Some(value.as_str()),
        _ => None,
    };
    if effect.operation.as_str() != "filesystem.metadata" {
        return false;
    }
    match (text("action"), text("spec")) {
        (Some("chmod"), Some(spec)) => {
            chmod_keeps_owner_access(spec, may_select_directory(view, effect))
        }
        // Taking ownership of one's own files changes nothing a later
        // command needs. Account identity is independent of shell variables.
        (Some("chown"), Some(spec)) => chown_user(spec).is_some_and(|user| {
            observation.facts().iter().any(|fact| {
                matches!(fact.value(), ObservationValue::ProcessIdentity {
                    observed: Observed::Ok { value },
                } if value.user.as_deref() == Some(user) || user == value.uid.to_string())
            })
        }),
        _ => false,
    }
}

/// Whether the permission change at `effect` targets a concrete directory
/// created by the same command or by an earlier directory creation in the
/// same invocation with no intervening conflicting work.
pub(super) fn permission_targets_created_directory(
    view: &PlanView<'_>,
    startup_code: bool,
    effect: usize,
    model_identity_established: impl Fn(usize) -> bool,
) -> bool {
    use effinterp_proto::{AttrValue, ProvenanceKind, ResourceExpr, ResourceIdentity};
    let plan = view.plan();
    let platform = view.authority().platform();
    let change = &plan.effects[effect];
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path },
    } = &change.resource
    else {
        return false;
    };
    // A single directory install sets the mode as part of creating it.
    // A separate mkdir has to establish the directory before chmod runs.
    let same_command = |left: &effinterp_proto::Effect, right: &effinterp_proto::Effect| {
        left.execution == right.execution
            && left.condition == right.condition
            && left.provenance.iter().any(|reference| {
                right.provenance.contains(reference)
                    && matches!(
                        plan.provenance[reference.0 as usize].kind,
                        ProvenanceKind::ModelApplication { .. }
                    )
            })
    };
    let creates_directory = |creation: &effinterp_proto::Effect| {
        creation.realm.is_host()
            && creation.operation.as_str() == "filesystem.create"
            && creation.attributes.get("directory") == Some(&AttrValue::Bool(true))
    };
    plan.effects[..effect]
        .iter()
        .enumerate()
        .any(|(index, creation)| {
            if !creates_directory(creation) || !model_identity_established(index) {
                return false;
            }
            let direct = creation.resource == change.resource;
            // mkdir -p can establish an absent ancestor of a named entry.
            // A failed mkdir can leave an existing file in place, and
            // today's absence says nothing about a later shell startup.
            let creates_parent = !direct
                && !startup_code
                && creation.attributes.get("parents") == Some(&AttrValue::Bool(true))
                && matches!(
                    &creation.resource,
                    ResourceExpr::Concrete {
                        identity: ResourceIdentity::FsPath { path: child },
                    } if lexically_contains(path, child, platform)
                        && lexically_contains(
                            crate::annotate::spelled_path(change).unwrap_or(path),
                            crate::annotate::spelled_path(creation).unwrap_or(child),
                            platform,
                        )
                )
                && observed_target_kind(view, path) == Some(PathKind::Missing);
            (direct || creates_parent)
                && (direct && same_command(creation, change)
                    || crate::bridge::git_content_selection::finishes_before(
                        plan, creation, change,
                    ) && invocation_adds_no_discarded_work(
                        view,
                        &|other_index, other| {
                            other_index == index
                                    || other_index == effect
                                    // Other operands of this mkdir can create
                                    // directories and leave existing entries intact.
                                    || creates_parent
                                        && creates_directory(other)
                                        && same_command(creation, other)
                                    || other.operation.as_str() == "filesystem.metadata"
                                    || runs_after_command(view, change, other)
                        },
                        Some(effect),
                        &[path],
                    ))
        })
}

/// Whether a permission change may be applied to a directory: it recurses,
/// or what it names is not established to be something else. A named path is
/// a file only when the host observed it as one, and a narrowed selection
/// leaves directories out only when its entry kinds do, a link included,
/// since chmod changes what a link leads to.
fn may_select_directory(view: &PlanView<'_>, effect: &effinterp_proto::Effect) -> bool {
    use effinterp_proto::{FsEntryKind, ResourceExpr, ResourceIdentity};
    if effect.attributes.get("recursive") == Some(&effinterp_proto::AttrValue::Bool(true)) {
        return true;
    }
    match &effect.resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => view.observed_path(path).is_none_or(|observed| {
            observed.kind() != PathKind::File && observed.target_kind() != Some(PathKind::File)
        }),
        resource => {
            crate::observation_request::selection_narrowing(resource).is_none_or(|narrowing| {
                narrowing.kinds.is_empty()
                    || narrowing
                        .kinds
                        .iter()
                        .any(|kind| matches!(kind, FsEntryKind::Directory | FsEntryKind::Symlink))
            })
        }
    }
}
