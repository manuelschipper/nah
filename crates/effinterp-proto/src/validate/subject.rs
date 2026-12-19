use std::fmt;

use crate::subject::{Subject, ToolCall};

/// A semantic invariant violated by an analyzed subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubjectValidationError {
    InvalidToolCall { message: &'static str },
    InvalidContext { message: &'static str },
    InvalidSource { message: &'static str },
}

impl fmt::Display for SubjectValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidToolCall { message }
            | Self::InvalidSource { message }
            | Self::InvalidContext { message } => f.write_str(message),
        }
    }
}

impl std::error::Error for SubjectValidationError {}

/// Subject validation rejects contradictory host context and source dialects
/// that disagree with the declared language, and checks typed tool arguments.
pub fn validate_subject(subject: &Subject) -> Result<(), SubjectValidationError> {
    let context = match subject {
        Subject::Exec { context, .. }
        | Subject::Shell { context, .. }
        | Subject::Source { context, .. }
        | Subject::ToolCall { context, .. } => Some(context),
        Subject::Sql { .. } => None,
    };
    if context.is_some_and(|context| {
        context
            .env_unset
            .iter()
            .any(|name| context.env.contains_key(name))
    }) {
        return Err(SubjectValidationError::InvalidContext {
            message: "environment name is both present and absent",
        });
    }
    if context.is_some_and(|context| {
        context
            .absent_users
            .iter()
            .any(|user| context.user_homes.contains_key(user))
    }) {
        return Err(SubjectValidationError::InvalidContext {
            message: "user both has a home and is absent",
        });
    }
    // Only JavaScript source runs with a JavaScript runtime's globals.
    if context.is_some_and(|context| !context.javascript_runtime.is_node())
        && !matches!(subject, Subject::Source { language, .. } if language == "js")
    {
        return Err(SubjectValidationError::InvalidContext {
            message: "javascript runtime names a subject that is not javascript source",
        });
    }
    // Only native tool calls expand tool paths according to the runtime's rules.
    if context.is_some_and(|context| !context.tool_path_expansion.is_literal())
        && !matches!(subject, Subject::ToolCall { .. })
    {
        return Err(SubjectValidationError::InvalidContext {
            message: "tool path expansion names a subject that is not a tool call",
        });
    }
    match subject {
        Subject::Source {
            language, dialect, ..
        } => {
            if !matches!(
                language.as_str(),
                "python"
                    | "js"
                    | "go"
                    | "ruby"
                    | "php"
                    | "java"
                    | "rust"
                    | "powershell"
                    | "cmd"
                    | "lua"
                    | "r"
                    | "julia"
                    | "perl"
                    | "swift"
            ) {
                return Err(SubjectValidationError::InvalidSource {
                    message: "unsupported source language",
                });
            }
            let valid_dialect = matches!(
                (language.as_str(), dialect),
                ("python", None | Some(crate::SourceDialect::Ipython))
                    | (
                        "js",
                        Some(crate::SourceDialect::Js | crate::SourceDialect::Ts)
                    )
                    | (
                        "go" | "ruby"
                            | "php"
                            | "java"
                            | "rust"
                            | "powershell"
                            | "cmd"
                            | "lua"
                            | "r"
                            | "julia"
                            | "perl"
                            | "swift",
                        None,
                    )
            );
            if !valid_dialect {
                return Err(SubjectValidationError::InvalidSource {
                    message: "source dialect does not match source language",
                });
            }
            Ok(())
        }
        Subject::ToolCall { call, .. } => validate_tool_call(call),
        _ => Ok(()),
    }
}

fn validate_tool_call(call: &ToolCall) -> Result<(), SubjectValidationError> {
    call.validation_error().map_or(Ok(()), |message| {
        Err(SubjectValidationError::InvalidToolCall { message })
    })
}
