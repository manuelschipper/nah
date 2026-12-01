use clap::ValueEnum;
use serde::Deserialize;
use serde_json::Value;

use crate::runtime::Runtime;
use crate::supplied_state::{ContextFixture, ObservationFixture};

use super::SESSION_SCHEMA;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SessionFile {
    schema: String,
    runtime: String,
    pub(super) session_id: Option<String>,
    /// The events begin at the session's start. A file that does not
    /// leaves every name whose sightings could have come earlier
    /// unobserved.
    pub(super) from_start: bool,
    pub(super) context: ContextFixture,
    pub(super) events: Vec<SessionEvent>,
}

#[derive(Deserialize)]
#[serde(
    rename = "Event",
    tag = "type",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub(super) enum SessionEvent {
    UserPrompt {
        text: String,
    },
    ToolCall {
        id: Option<String>,
        #[serde(default)]
        agent: Option<String>,
        tool: String,
        input: Value,
        state: Box<ObservationFixture>,
    },
    ToolResult {
        id: String,
        outcome: ToolResultOutcome,
        /// What the call returned to the model; absent where it was not
        /// recorded, which a call that did not run never has.
        #[serde(default)]
        output: Option<Value>,
        #[serde(default)]
        state: Option<Box<ObservationFixture>>,
    },
}

/// How a call ended, as its result reports it.
#[derive(Clone, Copy, Deserialize, serde::Serialize)]
#[serde(rename = "Outcome", rename_all = "snake_case")]
pub(super) enum ToolResultOutcome {
    Succeeded,
    Failed,
    NotRun,
    Ended,
}

/// Every event's supplied state must use the session context's platform.
pub(super) fn parse_session_file(text: &str) -> Result<(SessionFile, Runtime), String> {
    let session: SessionFile =
        serde_json::from_str(text).map_err(|error| format!("invalid session file: {error}"))?;
    if session.schema != SESSION_SCHEMA {
        return Err(format!(
            "invalid session file: schema is not `{SESSION_SCHEMA}`"
        ));
    }
    let runtime = Runtime::value_variants()
        .iter()
        .copied()
        .find(|runtime| runtime.cli_name() == session.runtime)
        .ok_or_else(|| {
            format!(
                "invalid session file: unknown runtime `{}`",
                session.runtime
            )
        })?;
    session.context.validate()?;
    for event in &session.events {
        match event {
            SessionEvent::ToolCall { state, .. }
            | SessionEvent::ToolResult {
                state: Some(state), ..
            } => {
                state
                    .validate()
                    .map_err(|error| format!("invalid session state: {error}"))?;
                if state.platform() != session.context.platform() {
                    return Err("invalid session state: its platform is not the context's".into());
                }
            }
            _ => {}
        }
    }
    Ok((session, runtime))
}
