//! cmd's `set`. Microsoft documents `set [<variable>=[<string>]]`,
//! `set [/p] <variable>=[<promptString>]` and `set /a <variable>=<expression>`.
//! `set` alone prints every environment variable, and `set NAME` prints those
//! whose names start with NAME, ignoring case. `set NAME=VALUE` assigns the
//! rest of the command text, trailing spaces and quotes included, and an
//! empty value removes the variable; `set "NAME=VALUE"` takes the value up to
//! the last quote. `set /p NAME=PROMPT` assigns a line read from standard
//! input. `/a` arithmetic stays outside the grammar.
//!
//! The command line's `%` references are expanded before any of its
//! commands run, so an assignment changes only the environment of the
//! programs launched after it (`set CODEX_HOME=dir & codex`). A batch file is
//! expanded one line at a time as it runs, which the walk does not follow, so
//! there an assignment ends the walk in a boundary.

use effinterp_proto::{
    BoundaryClass, BoundaryReason, Effect, Modality, Operation, ProvenanceRef, RequestAssurance,
    ResourceExpr, ResourceIdentity,
};

use crate::builder::PlanBuilder;

use super::{CmdWalk, Line, StageInput};

/// What one `set` command does, read from its command text.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum SetCommand {
    /// Print every variable, or those whose names start with the command's
    /// one operand word.
    List,
    /// Assign `value` to `name`; None removes the variable.
    Assign { name: String, value: Option<String> },
    /// `set /p NAME=PROMPT`: assign a line of standard input to `name`.
    Prompt { name: String },
    /// A form this grammar does not read.
    Unread(&'static str),
}

/// A variable `set` assigned earlier on the line.
pub(super) struct AssignedVariable {
    /// The variable as cmd spelled it when it was first assigned; Windows
    /// keeps that spelling when a later `set` names it in other case.
    pub(super) name: String,
    /// The value, or None when `set NAME=` removed it.
    pub(super) value: Option<ResourceExpr>,
    pub(super) node: ProvenanceRef,
}

/// Read a `set` command from its text, after phase-one `%` expansion; None
/// when the command is not `set`.
pub(super) fn read_set_command(command: &str) -> Option<SetCommand> {
    let command = command
        .trim_start()
        .trim_start_matches('@')
        .trim_start()
        .trim_end_matches(['\r', '\n']);
    let head = command.get(..3)?;
    let rest = &command[3..];
    if !head.eq_ignore_ascii_case("set") || rest.chars().next().is_some_and(|c| !c.is_whitespace())
    {
        return None;
    }
    let rest = rest.trim_start();
    if rest.trim_end().is_empty() {
        return Some(SetCommand::List);
    }
    if let Some(switch) = rest.strip_prefix('/') {
        let (letter, operand) = switch.split_at(switch.chars().next()?.len_utf8());
        return Some(match letter.to_ascii_lowercase().as_str() {
            "p" if operand.starts_with(char::is_whitespace) => {
                match assignment(operand.trim_start()) {
                    Some((name, _)) if !name.is_empty() => SetCommand::Prompt { name },
                    _ => SetCommand::Unread("cmd set /p does not name a variable"),
                }
            }
            "a" => SetCommand::Unread("cmd set /a arithmetic is outside the literal grammar"),
            _ => SetCommand::Unread("cmd set switch is outside the literal grammar"),
        });
    }
    Some(match assignment(rest) {
        Some((name, _)) if name.is_empty() => {
            SetCommand::Unread("cmd set assignment names no variable")
        }
        Some((name, value)) => SetCommand::Assign {
            name,
            value: (!value.is_empty()).then_some(value),
        },
        None => SetCommand::List,
    })
}

/// Split `NAME=VALUE` at its first `=`; None when the text holds none.
fn assignment(text: &str) -> Option<(String, String)> {
    let text = set_operand(text);
    let (name, value) = text.split_once('=')?;
    Some((name.to_string(), value.to_string()))
}

/// The text `set` reads its operand from: inside the outer quotes of a
/// quoted operand, otherwise the operand with its `^` escapes removed and
/// its quotes kept.
fn set_operand(text: &str) -> String {
    if let Some(quoted) = text.strip_prefix('"') {
        return match quoted.rfind('"') {
            Some(end) => quoted[..end].to_string(),
            None => quoted.to_string(),
        };
    }
    let mut unescaped = String::with_capacity(text.len());
    let mut quoted = false;
    let mut characters = text.chars();
    while let Some(character) = characters.next() {
        match character {
            '^' if !quoted => {
                if let Some(escaped) = characters.next() {
                    unescaped.push(escaped);
                }
            }
            '"' => {
                quoted = !quoted;
                unescaped.push(character);
            }
            character => unescaped.push(character),
        }
    }
    unescaped
}

/// The environment name glob of a `set PREFIX` listing, matching either
/// case of each letter as cmd does; None when the prefix spells a glob
/// character, which cmd takes literally.
fn listing_glob(prefix: &str) -> Option<String> {
    if prefix.contains(['*', '?', '[', ']', '\\']) {
        return None;
    }
    let mut glob = String::with_capacity(prefix.len() * 4 + 1);
    for character in prefix.chars() {
        let (lower, upper) = (
            character.to_ascii_lowercase(),
            character.to_ascii_uppercase(),
        );
        if lower == upper {
            glob.push(character);
        } else {
            glob.extend(['[', upper, lower, ']']);
        }
    }
    glob.push('*');
    Some(glob)
}

impl CmdWalk<'_> {
    /// Run a `set` command whose text is `source`, None when a `call` or
    /// `if` reached it, whose text the walk no longer has.
    pub(super) fn set_command(
        &mut self,
        builder: &mut PlanBuilder,
        line: &Line,
        input: StageInput,
        source: Option<&str>,
    ) -> Result<(), String> {
        let command = source
            .and_then(read_set_command)
            .ok_or("cmd set reached through another command is not read")?;
        let (name, value) = match command {
            // The operand words leave out the redirections, which send the
            // listing elsewhere but do not narrow it.
            SetCommand::List => {
                let glob = match &line.words[1..] {
                    [] => {
                        crate::models::environment_disclosure(builder, None, vec![self.node]);
                        return Ok(());
                    }
                    [prefix] => prefix
                        .text()
                        .as_deref()
                        .and_then(listing_glob)
                        .ok_or("cmd set prefix is not a literal name")?,
                    _ => return Err("cmd set prefix spans several words".into()),
                };
                if let Some(read) =
                    crate::models::environment_listing_disclosure(builder, &glob, vec![self.node])
                {
                    builder.note_program_environment_output(read);
                }
                return Ok(());
            }
            SetCommand::Unread(detail) => return Err(detail.into()),
            _ if self.batch.is_some() => {
                return Err(
                    "cmd set in a batch file changes what later lines expand, which this walk expands up front"
                        .into(),
                );
            }
            // The redirection's target would be cut out of the value.
            _ if !line.redirects.is_empty() => {
                return Err("cmd set assignment carries a redirection".into());
            }
            SetCommand::Assign { name, value } => {
                let value = value.map(|value| match self.set_text(&value) {
                    Some(value) => ResourceExpr::Literal { value },
                    None => crate::value::unresolved_resource("value"),
                });
                (name, value)
            }
            SetCommand::Prompt { name } => (name, Some(crate::value::unresolved_resource("value"))),
        };
        let Some(name) = self
            .set_text(&name)
            .filter(|name| !name.is_empty() && !name.contains('='))
        else {
            if !input.piped {
                // This assignment could have overwritten any value already
                // assigned on the line.
                for variable in &mut self.assigned {
                    variable.value = Some(crate::value::unresolved_resource("value"));
                }
            }
            return Err("cmd set variable name is not a recoverable name".into());
        };
        if matches!(value, Some(ResourceExpr::Unresolved { .. })) {
            crate::models::common::boundary(
                builder,
                self.node,
                BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                BoundaryClass::Unresolved,
                &["environment"],
                "cmd set variable value is not recoverable",
            );
        }
        builder.effect(Effect {
            id: Default::default(),
            operation: Operation::new("environment.write"),
            resource: ResourceExpr::Concrete {
                identity: ResourceIdentity::EnvironmentVariable { name: name.clone() },
            },
            attributes: Default::default(),
            modality: Modality::May,
            request_assurance: RequestAssurance::Exact,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: Default::default(),
            provenance: vec![self.node],
        });
        // A pipe stage runs in a child cmd of its own, whose environment
        // ends with it.
        if input.piped {
            return Ok(());
        }
        // After `&&`, `||` or `if` the assignment may not run, so later
        // programs see either value.
        let value = if self.conditional > 0 {
            Some(crate::value::unresolved_resource("value"))
        } else {
            value
        };
        let name = match self
            .assigned
            .iter()
            .position(|variable| variable.name.eq_ignore_ascii_case(&name))
        {
            Some(index) => self.assigned.remove(index).name,
            None => name,
        };
        self.assigned.push(AssignedVariable {
            name,
            value,
            node: self.node,
        });
        Ok(())
    }

    /// The assignment text after resolving deferred references, if every
    /// character is known.
    fn set_text(&self, text: &str) -> Option<String> {
        let mut expanded = String::with_capacity(text.len());
        for character in text.chars() {
            match self.deferred_text(character) {
                Some(text) => expanded.push_str(&text?),
                None => expanded.push(character),
            }
        }
        Some(expanded)
    }
}

#[cfg(test)]
mod tests {
    use super::{SetCommand, listing_glob, read_set_command};

    #[test]
    fn set_command_forms() {
        let assign = |name: &str, value: Option<&str>| {
            Some(SetCommand::Assign {
                name: name.into(),
                value: value.map(str::to_string),
            })
        };
        assert_eq!(read_set_command("set"), Some(SetCommand::List));
        assert_eq!(read_set_command("  SET  "), Some(SetCommand::List));
        assert_eq!(read_set_command("set G"), Some(SetCommand::List));
        // cmd keeps the spaces before the next separator in the value.
        assert_eq!(
            read_set_command(r"set CODEX_HOME=C:\temp\other "),
            assign("CODEX_HOME", Some(r"C:\temp\other "))
        );
        assert_eq!(
            read_set_command(r#"set "X=a b" trailing"#),
            assign("X", Some("a b"))
        );
        assert_eq!(
            read_set_command(r#"set X="a b""#),
            assign("X", Some(r#""a b""#))
        );
        assert_eq!(read_set_command("set X=a^&b"), assign("X", Some("a&b")));
        assert_eq!(read_set_command("set X="), assign("X", None));
        assert_eq!(
            read_set_command("set /p X=Name: "),
            Some(SetCommand::Prompt { name: "X".into() })
        );
        assert!(matches!(
            read_set_command("set /a X=1+1"),
            Some(SetCommand::Unread(_))
        ));
        assert!(matches!(
            read_set_command("set =x"),
            Some(SetCommand::Unread(_))
        ));
        assert_eq!(read_set_command("setx X 1"), None);
        assert_eq!(read_set_command("type x"), None);
        assert_eq!(listing_glob("Gh_1").as_deref(), Some("[Gg][Hh]_1*"));
        assert_eq!(listing_glob("G*"), None);
    }
}
