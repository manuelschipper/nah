use nah_effinterp::{
    CodexWindowsShellHost, EvidenceBudget, ObservedEnvValue, SelectedInput, SourceLanguage,
    resolve_codex_windows_shell_launches,
};
use nah_proto::ctx::{Ctx, SchemaVersion};
use nah_proto::observation::{
    EnvObservation, Observation, ObservationQuery, ObservationRequest, ObservationValue, Observed,
};
use nah_proto::tool::ToolCallInput;

use crate::code_input::CodeInput;

use super::analysis_refusal::{AnalysisRefusal, RecoveryAdvice, push_refusal};

/// One candidate engine input for a tool call. Only Codex Windows `Bash` calls
/// yield multiple candidates, one per Windows shell launch Codex may select.
pub(super) enum CandidateInput<'a> {
    Direct(SelectedInput<'a>),
    CodexWindowsLaunch {
        input: &'a ToolCallInput,
        label: String,
        argv: Vec<String>,
    },
}

impl<'a> CandidateInput<'a> {
    pub(super) fn selected(&self) -> SelectedInput<'_> {
        match self {
            Self::Direct(selected) => *selected,
            Self::CodexWindowsLaunch { input, argv, .. } => SelectedInput::Exec { input, argv },
        }
    }

    pub(super) fn label(&self) -> Option<&str> {
        match self {
            Self::Direct(_) => None,
            Self::CodexWindowsLaunch { label, .. } => Some(label.as_str()),
        }
    }
}

/// Validate the call site before selecting engine inputs. Incomplete adapter
/// normalization records a refusal and still lets the engine analyze the call.
/// Returns more than one input only when a runtime hook omits which shell runs
/// the command (Codex `Bash` on Windows), so every reachable launch is judged.
pub(super) fn select_tool_call_inputs<'a, F>(
    input: &'a ToolCallInput,
    code: Option<&'a CodeInput>,
    ctx: &Ctx,
    budget: &EvidenceBudget,
    observe: &mut F,
    refusals: &mut Vec<AnalysisRefusal>,
) -> Result<Vec<CandidateInput<'a>>, &'static str>
where
    F: FnMut(&ObservationRequest) -> Result<Observation, String>,
{
    if !input.normalization_complete() {
        push_refusal(
            refusals,
            AnalysisRefusal::new(
                "adapter-normalization",
                "incomplete",
                RecoveryAdvice::OperatorRequired,
            ),
        );
    }
    if input.call_site(ctx.platform()).is_err() {
        push_refusal(
            refusals,
            AnalysisRefusal::new("call-site", "invalid", RecoveryAdvice::OperatorRequired),
        );
        return Err("tool call could not be analyzed");
    }
    if input.tool() == "Bash"
        && !input
            .input()
            .as_object()
            .and_then(|object| object.get("command"))
            .is_some_and(serde_json::Value::is_string)
    {
        push_refusal(
            refusals,
            AnalysisRefusal::new(
                "bash-input",
                "invalid-command",
                RecoveryAdvice::CorrectOrSimplify,
            ),
        );
        return Err("Bash input could not be analyzed");
    }
    Ok(match code {
        Some(CodeInput::WindowsShellCandidates { command }) => {
            let host = observe_codex_windows_shell_host(observe);
            resolve_codex_windows_shell_launches(command, input.cwd(), &host, budget)
                .into_iter()
                .map(|launch| CandidateInput::CodexWindowsLaunch {
                    input,
                    label: launch.label,
                    argv: launch.argv,
                })
                .collect()
        }
        Some(code) => {
            let (source, language) = match code {
                CodeInput::Python { source } => (source, SourceLanguage::Python),
                CodeInput::PowerShell { source } => (source, SourceLanguage::PowerShell),
                CodeInput::OpenClawJavaScript { source, .. } => {
                    (source, SourceLanguage::JavaScript)
                }
                CodeInput::OpenClawTypeScript { source, .. } => {
                    (source, SourceLanguage::TypeScript)
                }
                CodeInput::OpenCodeJavaScript { source } => (source, SourceLanguage::BunJavaScript),
                CodeInput::WindowsShellCandidates { .. } => unreachable!("handled above"),
            };
            vec![CandidateInput::Direct(SelectedInput::Source {
                input,
                source,
                language,
            })]
        }
        None if input.tool() == "Bash" => vec![CandidateInput::Direct(SelectedInput::Shell(input))],
        None => vec![CandidateInput::Direct(SelectedInput::Native(input))],
    })
}

fn observe_codex_windows_shell_host<F>(observe: &mut F) -> CodexWindowsShellHost
where
    F: FnMut(&ObservationRequest) -> Result<Observation, String>,
{
    let queries = vec![
        ObservationQuery::Env {
            key: "codex-windows-powershell-path".into(),
            name: "CODEX_POWERSHELL_PATH".into(),
        },
        ObservationQuery::Env {
            key: "codex-windows-path".into(),
            name: "PATH".into(),
        },
        ObservationQuery::Env {
            key: "codex-windows-pathext".into(),
            name: "PATHEXT".into(),
        },
    ];
    let Ok(request) =
        ObservationRequest::new(SchemaVersion::V1, "codex-windows-shells-v1", queries)
    else {
        return CodexWindowsShellHost::default();
    };
    let Ok(observation) = observe(&request) else {
        return CodexWindowsShellHost::default();
    };
    let mut host = CodexWindowsShellHost::default();
    for fact in observation.facts() {
        let ObservationQuery::Env { name, .. } = fact.query() else {
            continue;
        };
        let ObservationValue::Env { observed } = fact.value() else {
            continue;
        };
        let value = match observed {
            Observed::Ok {
                value: EnvObservation::Value { text },
            } => ObservedEnvValue::Value(text.clone()),
            Observed::Ok {
                value: EnvObservation::Unset,
            } => ObservedEnvValue::Unset,
            Observed::Error { .. } => ObservedEnvValue::Unknown,
        };
        match name.as_str() {
            "CODEX_POWERSHELL_PATH" => host.codex_powershell_path = value,
            "PATH" => host.path = value,
            "PATHEXT" => host.pathext = value,
            _ => {}
        }
    }
    host
}
