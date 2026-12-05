//! How Nah's hints spell a nah command the operator runs: a block's nap and
//! rule suggestions, `nah wake`, and the like. On a managed machine only
//! root changes authority state, so a hint names the operator's root
//! command, `sudo` and the managed program's real path
//! ([`operator_command_line`], which the root gate's refusals and the TUI's
//! operator commands also use); elsewhere it names bare `nah`. Commands any
//! account runs (`nah log`, `nah why`, `nah test`) keep bare `nah`: the
//! managed install puts its program on every account's `PATH`.

use std::path::{Path, PathBuf};

/// How this machine's hints spell the operator's nah commands.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum OperatorHint {
    /// A user install, a broken managed install, or a running program
    /// that is not the root-owned managed one and so cannot be named under
    /// `sudo`. Run by that name on a managed machine, the command refuses
    /// with `managed-not-root` and names the root command itself.
    Bare,
    /// `sudo` and the managed program's real path.
    #[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
    Root(PathBuf),
}

impl OperatorHint {
    /// The operator's command line for `arguments`, the words after `nah`.
    pub(crate) fn command(&self, arguments: &[&str]) -> String {
        let arguments = arguments.iter().map(|word| operator_word(word));
        match self {
            Self::Bare => std::iter::once("nah".to_owned())
                .chain(arguments)
                .collect::<Vec<_>>()
                .join(" "),
            Self::Root(program) => operator_command_line(program, arguments),
        }
    }
}

/// How this machine's hints spell the operator's nah commands, from the
/// machine mode and the running program.
pub(crate) fn operator_hint() -> OperatorHint {
    match crate::managed_mode::machine_mode().as_ref() {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        crate::managed_mode::MachineMode::Managed(install) => {
            crate::managed_authority::root_program_operator_hint(
                install.owner(),
                std::env::current_exe().ok(),
            )
        }
        _ => OperatorHint::Bare,
    }
}

/// `sudo <program> <words>`: the operator's root command, its program
/// quoted for a POSIX shell only where it needs it. `words` are already
/// quoted ([`operator_word`]).
pub(crate) fn operator_command_line(
    program: &Path,
    words: impl IntoIterator<Item = String>,
) -> String {
    ["sudo".to_owned(), operator_word(&program.to_string_lossy())]
        .into_iter()
        .chain(words)
        .collect::<Vec<_>>()
        .join(" ")
}

/// One word of an operator command, quoted for a POSIX shell only where it
/// needs it.
pub(crate) fn operator_word(word: &str) -> String {
    let plain = !word.is_empty()
        && word
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/._-=+:,@".contains(&byte));
    if plain {
        word.to_owned()
    } else {
        crate::commands::quote_posix_shell_word(word)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operator_command_quotes_only_words_that_need_it() {
        assert_eq!(
            OperatorHint::Root("/opt/nah/bin/nah".into())
                .command(&["nap", "--user", "agents", "work"]),
            "sudo /opt/nah/bin/nah nap --user agents work"
        );
        assert_eq!(
            OperatorHint::Root("/Applications/My Nah/nah".into()).command(&["it's"]),
            "sudo '/Applications/My Nah/nah' 'it'\"'\"'s'"
        );
        assert_eq!(
            OperatorHint::Bare.command(&["rule", "off", "work/stash-clear"]),
            "nah rule off work/stash-clear"
        );
    }
}
