//! Files the writing invocation leaves for the next shell startup.

use std::sync::Arc;

use effinterp_engine::{
    SourceNamespace, SourcePattern, SourcePurpose, SourceRefusal, SourceRequest, SourceResolver,
    SourceResponse, UnavailableReason, sequential_shell_command,
};
use effinterp_proto::{
    AttrValue, ByteSpan, Condition, ConditionKind, Effect, ObservationOutcome, Plan, ResourceExpr,
    ResourceIdentity,
};

use super::git_content_selection::finishes_before;
use super::shell_order::{common_shell, shell_effect_span, shell_source};
use crate::observation_request::effect_path_observation;
use crate::source_observation::{SourceObservation, SourceProvider};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct StartupSourceWrites {
    pub plan: Arc<Plan>,
    pub profile_write: usize,
    pub parent: Option<Arc<Self>>,
}

pub(super) struct StartupSources<'a> {
    pub initial: &'a dyn SourceProvider,
    pub written: &'a StartupSourceWrites,
}

/// Whether a host effect may change what a path holds: a write, create,
/// delete, move or mount.
pub(super) fn file_mutation(effect: &Effect) -> bool {
    effect.realm.is_host()
        && matches!(
            effect.operation.as_str(),
            "filesystem.write"
                | "filesystem.create"
                | "filesystem.delete"
                | "filesystem.move"
                | "filesystem.mount"
                | "filesystem.unmount"
        )
}

fn sequential_command<'a>(
    plan: &'a Plan,
    earlier: &Effect,
    later: &Effect,
) -> Option<(&'a str, ByteSpan)> {
    let shell = common_shell(plan, earlier, later)?;
    let source = shell_source(plan, shell)?;
    let (start, end) = shell_effect_span(plan, earlier, shell)?;
    let earlier = ByteSpan { start, end };
    let (start, end) = shell_effect_span(plan, later, shell)?;
    Some((
        source,
        sequential_shell_command(source, earlier, ByteSpan { start, end })?,
    ))
}

/// A later write can supply a loader once both commands have finished.
/// Require it on the profile's path through the call, including when it
/// follows the profile command's success directly in an `&&` list.
fn establishes_after_profile(plan: &Plan, profile: &Effect, writer: &Effect) -> bool {
    let Some((source, profile_command)) = sequential_command(plan, profile, writer) else {
        return false;
    };
    let Some(condition) = &writer.condition else {
        return true;
    };
    if profile.condition.as_ref() == Some(condition) {
        return !condition.is_widened();
    }
    let Condition::Atom { atom } = condition else {
        return false;
    };
    if profile.condition.is_some()
        || atom.origin.kind != ConditionKind::ShortCircuit
        || atom.polarity != Some(true)
        || atom.origin.call_instance.is_some()
    {
        return false;
    }
    atom.origin.span == profile_command
        && atom.origin.source_digest
            == effinterp_proto::stable_hash(effinterp_proto::CONDITION_SOURCE_HASH_DOMAIN, &source)
}

impl SourceResolver for StartupSources<'_> {
    fn source_project_root(&self) -> Option<&str> {
        self.initial.source_project_root()
    }

    fn predicted_source(
        &self,
        request: SourceRequest<'_>,
    ) -> Option<Result<(&str, bool), SourceRefusal>> {
        if request.namespace != SourceNamespace::Host
            || request.purpose != SourcePurpose::InvocationInput
        {
            return None;
        }
        let stale = || Err(SourceRefusal::Unavailable(UnavailableReason::Stale));
        let mut written = Some(self.written);
        while let Some(state) = written {
            let plan = &state.plan;
            let mutations = || plan.effects.iter().filter(|effect| file_mutation(effect));
            let names_source = |effect: &Effect| {
                let ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { path },
                } = &effect.resource
                else {
                    return false;
                };
                // The write may name the followed path while the profile
                // uses the same spelling the writer used (such as /tmp).
                path == request.path
                    || matches!(effect_path_observation(plan, effect),
                        Some((spelling, ObservationOutcome::Path(fact)))
                            if spelling == request.path
                                && fact.followed.known().is_some_and(|target| target.path == *path))
            };
            let may_reach = |effect: &Effect| {
                !self
                    .initial
                    .source_mutation_disjoint(&effect.resource, request)
            };
            let Some(writer) = mutations().rev().find(|effect| names_source(effect)) else {
                if state.parent.is_some() && mutations().any(may_reach) {
                    return Some(stale());
                }
                written = state.parent.as_deref();
                continue;
            };
            let profile = &plan.effects[state.profile_write];
            let later = establishes_after_profile(plan, profile, writer);
            let ordered = later || finishes_before(plan, writer, profile);
            // If the sole mutation can be skipped, the admitted initial
            // file is still a possible source. A refusal would hide it.
            if state.parent.is_none()
                && profile.condition.is_none()
                && !ordered
                && writer
                    .condition
                    .as_ref()
                    .is_some_and(|condition| !condition.is_widened())
                && !mutations().any(|effect| effect.id != writer.id && may_reach(effect))
            {
                return None;
            }
            let Some(AttrValue::String(content)) = writer.attributes.get("written_content") else {
                return Some(stale());
            };
            if writer.attributes.get("written_file_complete") != Some(&AttrValue::Bool(true))
                || !ordered
                || mutations().any(|effect| {
                    effect.id != writer.id
                        && may_reach(effect)
                        && !finishes_before(plan, effect, writer)
                        && !(later && sequential_command(plan, effect, writer).is_some())
                })
            {
                return Some(stale());
            }
            let from_request =
                writer.attributes.get("written_from_subject") == Some(&AttrValue::Bool(true));
            return Some(Ok((content, from_request)));
        }
        None
    }

    fn resolve(&self, request: SourceRequest<'_>) -> SourceResponse {
        self.initial.resolve(request)
    }

    fn matching(&self, pattern: &SourcePattern) -> Option<Vec<String>> {
        self.initial.matching(pattern)
    }

    fn source_mutation_disjoint(
        &self,
        resource: &ResourceExpr,
        request: SourceRequest<'_>,
    ) -> bool {
        self.initial.source_mutation_disjoint(resource, request)
    }

    fn siblings(&self, path: &str) -> Option<Vec<String>> {
        self.initial.siblings(path)
    }

    fn python_native_candidates_absent(&self, request: SourceRequest<'_>) -> bool {
        self.initial.python_native_candidates_absent(request)
    }

    fn python_extension_suffixes(
        &self,
        executable: &str,
        cwd: Option<&str>,
    ) -> Option<Vec<String>> {
        self.initial.python_extension_suffixes(executable, cwd)
    }
}

impl SourceProvider for StartupSources<'_> {
    fn observations(&self) -> Vec<SourceObservation> {
        self.initial.observations()
    }
}
