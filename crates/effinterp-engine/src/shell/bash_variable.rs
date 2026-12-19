//! The BASH variable bash sets itself. When bash starts it sets BASH to the
//! path it was started by, whatever its environment held, and does not
//! export it (bash(1), Shell Variables). Which bash binary that is stays
//! unknown here, but its program is bash: a use as a command head runs bash,
//! as `PY=$(pyenv which python)` runs python (`Shell::expand_variable`).
//! `sh` may be bash, which sets BASH as `sh` too; any other shell inherits
//! BASH only if it was exported.
//!
//! `analyze_shell` starts each walk with the entry `startup_bash_variable`
//! builds, and parameter expansion asks `startup_bash_reading` whether a use
//! still reads it.

use std::collections::BTreeSet;

use crate::builder::{PlanBuilder, ScriptInterpreter};
use crate::program_roles::{ProgramRoleKind, program_role};

use super::CapturedName;
use super::lex::ShellSpan;
use super::saturation_memos::variable_saturation_key;
use super::shell_env::VarEntry;

/// Whether the shell reading a script is bash, as far as BASH goes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum BashShell {
    /// Bash: BASH is set to a path naming bash and is never empty.
    Certainly,
    /// A shell Nah cannot name, which may be bash or another: BASH is bash's
    /// path or what that shell inherited.
    Possibly,
}

/// Whether the shell reading the current script sets BASH. The call's own
/// shell is bash when the runtime says so (`ScriptInterpreter::Root`). `sh`
/// may be bash: macOS's `/bin/sh` runs bash, as does `sh` on several Linux
/// distributions, and bash started as `sh` still sets BASH. Git runs the
/// commands its settings name through `/bin/sh`. A named shell other than
/// bash and sh (dash, zsh, ...) does not set it. A launcher that hands the
/// script to a shell it does not name (`su -c`, `flock -c`, `parallel`), a
/// script with no evidence of its interpreter and a runtime shell Nah cannot
/// name may each be bash.
pub(super) fn bash_shell(builder: &PlanBuilder) -> Option<BashShell> {
    match builder.script_interpreter() {
        ScriptInterpreter::Root | ScriptInterpreter::Program("bash") => Some(BashShell::Certainly),
        ScriptInterpreter::Program("sh") => Some(BashShell::Possibly),
        ScriptInterpreter::Program(program)
            if program_role(program, ProgramRoleKind::Shell).is_some() =>
        {
            None
        }
        ScriptInterpreter::Program(_)
        | ScriptInterpreter::Unknown
        | ScriptInterpreter::Unresolved => Some(BashShell::Possibly),
    }
}

/// The BASH a shell starts with. Its readings are `bash`, and for a shell
/// that may be another, what that shell inherited: empty when it was unset
/// (`inherited_unset`), the inherited literal, or any value when the
/// inherited value is unknown.
pub(super) fn startup_bash_variable(
    shell: BashShell,
    inherited_unset: bool,
    inherited: Option<&VarEntry>,
) -> VarEntry {
    let mut may = BTreeSet::from(["bash".to_string()]);
    let mut inherited_unknown = false;
    if shell == BashShell::Possibly {
        match inherited {
            _ if inherited_unset => {
                may.insert(String::new());
            }
            Some(VarEntry {
                value: Some(value), ..
            }) => {
                may.insert(value.clone());
            }
            _ => inherited_unknown = true,
        }
    }
    VarEntry {
        nameref: false,
        branches: Vec::new(),
        value: None,
        saturation_key: variable_saturation_key(None, &may, None, false, inherited_unknown),
        may,
        unresolved_default_override: inherited_unknown,
        word: None,
        word_condition: None,
        conditional_word: None,
        conditional_literal: None,
        span: ShellSpan { start: 0, end: 0 },
        node: None,
        antecedents: Vec::new(),
        producers: Vec::new(),
        producers_condition: None,
        earlier_producers: Vec::new(),
        script_set: false,
        script_may_set: false,
        may_be_unset: shell == BashShell::Possibly && inherited_unset,
        spelled_by_call: false,
        captured_name: CapturedName::Visible,
        transparent_writes: Vec::new(),
    }
}

/// Whether `entry` of `name` is still the BASH the shell started with
/// (`startup_bash_variable`), which the script has not written, and in which
/// kind of shell. Only that entry is unknown, unwritten and holds the reading
/// `bash`; an inherited or imported BASH has a literal value or is marked
/// script-set.
pub(in crate::shell) fn startup_bash_reading(name: &str, entry: &VarEntry) -> Option<BashShell> {
    (name == "BASH"
        && !entry.script_set
        && !entry.script_may_set
        && entry.value.is_none()
        && entry.word.is_none()
        && entry.may.contains("bash"))
    .then_some(
        if entry.may.len() == 1 && !entry.unresolved_default_override {
            BashShell::Certainly
        } else {
            BashShell::Possibly
        },
    )
}

/// After `${BASH:=WORD}` or `${BASH=WORD}` in a shell that may not be bash,
/// BASH holds either its startup reading or WORD: bash keeps its own path,
/// and a shell that inherited BASH unset assigns WORD. `word` is the default
/// word's literal text.
pub(in crate::shell) fn assign_startup_bash_default(entry: &mut VarEntry, word: &str) {
    entry.may.insert(word.to_string());
    entry.saturation_key = variable_saturation_key(
        None,
        &entry.may,
        None,
        false,
        entry.unresolved_default_override,
    );
}
