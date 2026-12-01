//! Which variable values a literal `case` or `test` match can narrow.

use crate::builder::PlanBuilder;
use crate::shell::Shell;
use crate::shell::lex::ShellSpan;
use crate::shell::shell_env::{ShellEnv, VarEntry};

use super::bind_scalar_variable;

/// Whether `entry` of `name` is the OLDPWD the shell started with
/// (`shell::analyze_shell`), unknown and not yet set by the script.
pub(in crate::shell) fn inherited_previous_directory(name: &str, entry: &VarEntry) -> bool {
    name == "OLDPWD" && entry.value.is_none() && !entry.script_set && !entry.script_may_set
}

impl Shell<'_> {
    /// Within a `case` arm whose literal pattern `value` the lone variable
    /// subject `name` matched, or a command that runs only when a `test`
    /// found the variable equal to `value`, the variable holds `value`. Only
    /// a value the script bound is narrowed, keeping the producers it
    /// carries, and the unknown OLDPWD the shell started with
    /// (`inherited_previous_directory`), which a delete through it then
    /// names; any other inherited value keeps its environment read.
    pub(in crate::shell) fn narrow_variable_on_match(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        name: &str,
        value: &str,
        span: ShellSpan,
        conditional: bool,
    ) {
        // Under `nocasematch`, a `case` or `[[` match leaves the variable any
        // spelling of `value`, which may name another file; a `test` or `[`
        // comparison is exact, but is not narrowed apart from them.
        if env.nocasematch {
            return;
        }
        let Some(entry) = env.vars.get(name).filter(|entry| {
            (entry.script_set || inherited_previous_directory(name, entry))
                && !entry.nameref
                && !env.readonly.contains(name)
                && !env.arrays.contains_key(name)
        }) else {
            return;
        };
        let antecedents = entry.antecedents.clone();
        let producers = entry.producers.clone();
        bind_scalar_variable(
            builder,
            env,
            name.to_string(),
            Some(value.to_string()),
            conditional,
            false,
            span,
            antecedents,
            producers,
        );
    }
}
