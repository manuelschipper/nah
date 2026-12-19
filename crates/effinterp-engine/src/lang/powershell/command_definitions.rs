//! The command names a PowerShell script defines for the session that runs
//! it, read with the frontend's own statement, function and alias grammar.

use super::cmdlet_parameters::{SET_ALIAS, read_cmdlet_parameters};
use super::ps_words::{ps_statement_words, ps_statements};
use super::{call_operator_operand, ps_function_definition, resolved_command};

/// The command names PowerShell `source` defines where it runs: the name of
/// each `function` or `filter` statement and each name `Set-Alias` or
/// `New-Alias` (or their built-in aliases `sal` and `nal`) binds, also when
/// run through the call operator `&`, with a scope qualifier such as
/// `global:` dropped. PowerShell resolves an alias, then a function, before
/// a program on `PATH` (about_Command_Precedence), so each name runs the
/// definition in place of the program. `None` when the
/// statements cannot be read. Unsupported: a definition inside a block (an
/// `if` body), through the `Function:` or `Alias:` drive (`Set-Item
/// Function:ssh`), or of a name the statement computes, which this reader
/// leaves unknown.
pub fn powershell_command_definitions(source: &str) -> Option<Vec<String>> {
    let mut names = Vec::new();
    for (statement, _) in ps_statements(source).ok()? {
        if let Some(name) = ps_function_definition(&statement) {
            names.push(unscoped_command_name(name).to_owned());
            continue;
        }
        // `& Set-Alias ...` and `& 'Set-Alias' ...` run the cmdlet too.
        let (call, statement) = call_operator_operand(&statement);
        let Ok(parsed) = ps_statement_words(statement) else {
            continue;
        };
        let Some((head, arguments)) = parsed.words.split_first() else {
            continue;
        };
        let command = resolved_command(&head.text);
        if (head.quoted && !call)
            || !(command.eq_ignore_ascii_case("Set-Alias")
                || command.eq_ignore_ascii_case("New-Alias"))
        {
            continue;
        }
        let Ok(bound) = read_cmdlet_parameters(arguments, &SET_ALIAS) else {
            continue;
        };
        let literal_name = bound
            .word("Name")
            .and_then(|index| arguments.get(index))
            .is_none_or(|word| !word.expandable);
        if let Ok(Some(name)) = bound.value("Name")
            && literal_name
            && !bound.switch("WhatIf")
        {
            names.push(unscoped_command_name(name).to_owned());
        }
    }
    Some(names)
}

/// A command name without the scope qualifier (`global:`, `script:`,
/// `local:`, `private:`) that only says where the definition is kept.
fn unscoped_command_name(name: &str) -> &str {
    name.split_once(':')
        .filter(|(scope, _)| {
            ["global", "script", "local", "private"]
                .iter()
                .any(|known| known.eq_ignore_ascii_case(scope))
        })
        .map_or(name, |(_, name)| name)
}
