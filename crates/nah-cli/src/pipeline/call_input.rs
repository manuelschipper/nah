use nah_effinterp::{SelectedInput, SourceLanguage};
use nah_proto::ctx::Ctx;
use nah_proto::tool::ToolCallInput;

use crate::code_input::CodeInput;

use super::analysis_refusal::{AnalysisRefusal, RecoveryAdvice, push_refusal};

/// Validate the call site before selecting engine input. Incomplete adapter
/// normalization records a refusal and still lets the engine analyze the call.
pub(super) fn select_tool_call_input<'a>(
    input: &'a ToolCallInput,
    code: Option<&'a CodeInput>,
    ctx: &Ctx,
    refusals: &mut Vec<AnalysisRefusal>,
) -> Result<SelectedInput<'a>, &'static str> {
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
            };
            SelectedInput::Source {
                input,
                source,
                language,
            }
        }
        None if input.tool() == "Bash" => SelectedInput::Shell(input),
        None => SelectedInput::Native(input),
    })
}
