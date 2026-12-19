use std::collections::BTreeMap;
use std::sync::Arc;

use nah_proto::ctx::{AbsolutePath, Ctx};
use nah_proto::observation::{Observation, ObservationRequest, PathKind};
use nah_proto::runtime_protection::SelfProtectionProjection;
use nah_proto::tool::ToolCallInput;
use serde_json::Value;

use crate::code_input::CodeInput;
use crate::pipeline::DecisionResult;
use crate::runtime::Runtime;
use crate::session_memory::world::World;
use crate::session_memory::{self, Host};
use crate::supplied_state::ObservationFixture;

use super::archives;
use super::call_facts::{export_call_facts, matched_guard_rules};
use super::supplied_world::SuppliedWorld;
use super::unobserved::{
    ReplayObservationResolver, UnobservedLog, record_unobserved, take_unobserved,
};

/// What every call of one replay shares.
pub(super) struct ReplayDecisionContext<'a> {
    pub(super) ctx: &'a Ctx,
    pub(super) protection: SelfProtectionProjection,
    pub(super) mode: nah_policy::EnforcementMode,
    pub(super) log: UnobservedLog,
}

impl ReplayDecisionContext<'_> {
    /// Decides one call as the live hook does and returns its facts and its
    /// decision with session memory applied.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn decide_replayed_call<'a>(
        &self,
        runtime: Runtime,
        (tool, arguments): (&str, &Value),
        state: &ObservationFixture,
        session_id: Option<&str>,
        call: Option<(&str, Option<&str>)>,
        ledgers: &AbsolutePath,
        all_paused: bool,
        retained_pid_files: impl Iterator<Item = &'a String>,
    ) -> Result<(Value, DecisionResult), String> {
        let (inputs, code) = crate::commands::runtime_tool_call(
            runtime,
            tool,
            arguments.clone(),
            &state.cwd,
            state.platform(),
            self.ctx.home(),
        )
        .map_err(|error| format!("{} rejects a tool call: {error}", runtime.cli_name()))?;
        // Every adapter lowers a call to one input.
        let input = inputs
            .into_iter()
            .next()
            .expect("a tool call lowers to an input")
            .with_project_dirs(state.project_dirs.clone())
            .with_session(session_id.map(str::to_owned));
        let world = SuppliedWorld {
            state: Some(state),
            log: &self.log,
        };
        // The shell the hook found in its environment, as the state records it.
        let input = input
            .with_shell(runtime.command_shell(
                state.platform() == nah_proto::ctx::Platform::Windows,
                |name| world.env(name),
            ))
            .with_tool_path_expansion(runtime.tool_path_expansion());
        // What choosing the shell asked, which every verdict rests on.
        let shell = self
            .log
            .lock()
            .expect("the unobserved log is never poisoned")
            .clone();
        let mut archive_snapshots = BTreeMap::new();
        let mut result = self.decide(
            &input,
            code.as_ref(),
            state,
            Some(&mut archive_snapshots),
            retained_pid_files.cloned(),
        );
        let matched_rules = matched_guard_rules(&result);
        let decide_shell =
            |input: &ToolCallInput| self.decide(input, None, state, None, std::iter::empty());
        let host = Host {
            ctx: self.ctx,
            ledgers,
            ledgers_platform: crate::live_state::host_platform(),
            world: &world,
            decide_shell: &decide_shell,
            call,
            progress: None,
            append_only_memory: None,
        };
        // Antigravity's adapter leaves a call with no id out of session
        // memory, since no post-call event will name it.
        let unfollowed = runtime == Runtime::Antigravity && call.is_none();
        let applied = session_memory::apply(
            &input,
            runtime,
            &host,
            &mut result,
            all_paused || unfollowed,
        );
        let mut facts = export_call_facts(
            &result,
            &matched_rules,
            &applied,
            take_unobserved(&self.log),
            &shell,
        );
        if let Some(analysis) = result.effinterp() {
            archives::export(analysis.plan(), &archive_snapshots, state, &mut facts);
        }
        if let Some(call) = &applied.facts {
            let plans: Vec<_> = result
                .effinterp_analyses()
                .map(|analysis| analysis.plan())
                .collect();
            if !plans.is_empty() {
                call.export_git_staging(
                    &plans,
                    result.observation(),
                    self.ctx,
                    &mut facts["call_facts"],
                );
            }
        }
        Ok((facts, result))
    }

    /// One decision from `state`, noting what it asked that `state` does
    /// not declare.
    fn decide(
        &self,
        input: &ToolCallInput,
        code: Option<&CodeInput>,
        state: &ObservationFixture,
        archive_snapshots: Option<&mut BTreeMap<String, Vec<u8>>>,
        retained_pid_files: impl Iterator<Item = String>,
    ) -> DecisionResult {
        let sources = match state.sources(self.ctx.home()) {
            Ok(sources) if archive_snapshots.is_some() => sources.with_archive_snapshots(),
            Ok(sources) => sources,
            Err(error) => {
                record_unobserved(&self.log, "source", &error, "decision");
                return crate::pipeline::failed_delegate(
                    "session-replay",
                    "state",
                    "the supplied state could not serve sources",
                );
            }
        }
        .with_retained_pid_files(retained_pid_files);
        let observations: Arc<dyn crate::ObservationResolver> =
            Arc::new(ReplayObservationResolver {
                inner: state.observations(),
                log: self.log.clone(),
            });
        let result = crate::pipeline::decide_supplied(
            input,
            code,
            self.ctx,
            &self.protection,
            self.mode,
            &sources,
            observations,
            |request: &ObservationRequest| -> Result<Observation, String> {
                let observation = state.observation(request).inspect_err(|error| {
                    record_unobserved(&self.log, "observation", error, "decision");
                })?;
                // A query the state answers only as unavailable, such as Git
                // state for pathspecs it does not declare, is unobserved too.
                for fact in observation.facts() {
                    if observation_failed(&serde_json::to_value(fact.value()).unwrap_or_default()) {
                        let query = serde_json::to_string(fact.query()).unwrap_or_default();
                        record_unobserved(&self.log, "observation", &query, "decision");
                    }
                }
                Ok(observation)
            },
        );
        if let Some(snapshots) = archive_snapshots {
            *snapshots = sources.take_archive_snapshots();
        }
        use crate::SourceProvider;
        for observed in sources.observations() {
            // A file the state declares without its bytes was not read
            // either; a missing one or a folder is a fact.
            if let nah_effinterp::SourceObservation::Unavailable { demanded, .. } = observed
                && state.declared_path(&demanded).is_none_or(|entry| {
                    entry.kind == PathKind::File && entry.contents.is_none() && !entry.oversize
                })
            {
                record_unobserved(&self.log, "source", &demanded, "decision");
            }
        }
        result
    }
}

/// Whether an observed value, as JSON, says it could not be observed.
fn observation_failed(value: &Value) -> bool {
    match value {
        Value::Object(map) => map
            .iter()
            .any(|(key, value)| key == "status" && value == "error" || observation_failed(value)),
        Value::Array(items) => items.iter().any(observation_failed),
        _ => false,
    }
}
