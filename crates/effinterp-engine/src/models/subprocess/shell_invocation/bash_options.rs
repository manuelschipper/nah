use crate::word::Word;
use effinterp_proto::{OsDialect, ResourceExpr};
use std::collections::BTreeMap;

// Bash 3.2 and 5.3 shell.c, parse_long_options and parse_shell_options.
// A leading single dash also introduces an exact long name. Once a short
// word is seen, every subsequent option word is parsed as a short cluster.
#[derive(Default)]
pub(crate) struct BashOptions {
    pub(super) end: usize,
    pub(super) command: bool,
    pub(super) stdin: bool,
    pub(super) interactive: bool,
    pub(super) login: Option<&'static str>,
    pub(super) posix: Option<bool>,
    pub(super) privileged: bool,
    pub(super) no_profile: bool,
    pub(super) no_rc: bool,
    pub(super) rcfile: Option<(&'static str, usize)>,
    pub(super) noexec: bool,
    pub(super) pretty_print: bool,
    pub(super) verbose: bool,
    pub(super) exit: bool,
    pub(super) missing_value: Option<&'static str>,
    pub(super) rejected: Vec<(u32, String)>,
    pub(super) rejected_values: Vec<String>,
    pub(super) boundaries: Vec<String>,
    bash32: bool,
    set_letters: BTreeMap<char, bool>,
    shopts: BTreeMap<&'static str, bool>,
    pub(crate) uncertain: bool,
}

pub(super) enum LongOption {
    Exit,
    RcFile(&'static str),
    Login,
    NoProfile,
    NoRc,
    Posix,
    Verbose,
    DumpStrings,
    PrettyPrint,
    Boundary,
    Silent,
}

pub(super) enum ShortOption {
    Command,
    Login,
    Stdin,
    DumpStrings,
    Interactive,
    NoExec,
    Privileged,
    Verbose,
    Named(NamedList),
    Boundary,
    Plain,
}

impl ShortOption {
    pub(super) fn takes_name(&self) -> bool {
        matches!(self, Self::Named(_))
    }
}

pub(super) enum NamedList {
    Set,
    Shopt,
}

enum NamedOption {
    NoExec,
    Verbose,
    Privileged,
    Posix,
    SetLetter(char),
    Shopt(&'static str, ShoptMode),
    Boundary,
    Silent,
}

enum ShoptMode {
    Modeled,
    WhenEnabled,
    Boundary,
}

include!(concat!(env!("OUT_DIR"), "/bash_options.rs"));

impl BashOptions {
    pub(crate) fn is_apple_system_bash(os: OsDialect, path: Option<&str>) -> bool {
        os == OsDialect::Macos && path == Some("/bin/bash")
    }

    /// Process resources store the arguments after argv[0].
    pub(crate) fn from_resource_arguments(argv: &[ResourceExpr], bash32: bool) -> Self {
        let argv = std::iter::once(Word::literal("bash"))
            .chain(argv.iter().map(crate::nest::argument_word))
            .collect::<Vec<_>>();
        Self::parse(&argv, bash32)
    }

    pub(crate) fn imports_shellopts(&self) -> bool {
        !self.privileged
    }

    pub(crate) fn imports_functions(&self) -> bool {
        !self.privileged
    }

    pub(crate) fn imports_bashopts(&self) -> bool {
        !self.bash32 && self.imports_shellopts()
    }

    pub(crate) fn set_option(&self, letter: Option<char>, name: &str) -> bool {
        self.uncertain
            || if name == "posix" {
                self.posix == Some(true)
            } else {
                letter.is_some_and(|letter| self.set_letters.get(&letter) == Some(&true))
            }
    }

    /// POSIX mode as the launch states it: `Some(true)` for `--posix` or
    /// `-o posix`, `Some(false)` for `+o posix`, `None` when unnamed.
    pub(crate) fn posix_option(&self) -> Option<bool> {
        self.posix
    }

    pub(crate) fn shopt(&self, name: &str) -> Option<bool> {
        self.shopts.get(name).copied()
    }

    pub(crate) fn expands_aliases(&self) -> bool {
        self.uncertain
            || self
                .shopt("expand_aliases")
                .unwrap_or(self.interactive || self.posix == Some(true))
    }

    pub(super) fn parse(argv: &[Word], bash32: bool) -> Self {
        let mut options = Self {
            bash32,
            ..Self::default()
        };
        let mut index = 1;
        let mut dump_strings = false;
        while let Some(word) = argv.get(index).and_then(Word::as_literal) {
            match long_option(word, bash32) {
                Some(LongOption::Exit) => options.exit = true,
                Some(LongOption::RcFile(flag)) => {
                    if argv.get(index + 1).is_none() {
                        options.missing_value = Some(flag);
                        return options;
                    }
                    index += 1;
                    options.rcfile = Some((flag, index));
                }
                Some(LongOption::Login) => options.login = Some("--login"),
                Some(LongOption::NoProfile) => options.no_profile = true,
                Some(LongOption::NoRc) => options.no_rc = true,
                Some(LongOption::Posix) => options.posix = Some(true),
                Some(LongOption::Verbose) => {
                    options.verbose = true;
                    options.set_letters.insert('v', true);
                }
                Some(LongOption::DumpStrings) => dump_strings = true,
                Some(LongOption::PrettyPrint) => options.pretty_print = true,
                Some(LongOption::Boundary) => options.boundaries.push(format!("Bash {word} mode")),
                Some(LongOption::Silent) => {}
                None if word.starts_with("--") && word != "--" => {
                    options.rejected.push((index as u32, word.into()));
                }
                None => break,
            }
            index += 1;
        }
        if options.exit {
            return options;
        }

        while let Some(word) = argv.get(index) {
            let prefix = word.literal_prefix();
            let Some(cluster) = prefix.strip_prefix(['-', '+']) else {
                options.uncertain =
                    word.as_literal().is_none() && !options.command || options.uncertain;
                break;
            };
            if cluster.is_empty() && word.as_literal().is_none() {
                options.uncertain = true;
                break;
            }
            if matches!(word.as_literal(), Some("-" | "--")) {
                index += 1;
                break;
            }
            let mut next = index + 1;
            if word.as_literal().is_none() {
                options.uncertain = true;
                options
                    .boundaries
                    .push(format!("Bash {prefix} option word"));
            }
            if prefix.starts_with("--") {
                options.rejected.push((index as u32, prefix.into()));
                index = next;
                continue;
            }
            let enabled = prefix.starts_with('-');
            let mut rejected = false;
            for letter in cluster.chars() {
                options.set_letters.insert(letter, enabled);
                match short_option(letter, bash32) {
                    // The parser's special letters do not consult the sign.
                    Some(ShortOption::Command) => options.command = true,
                    Some(ShortOption::Login) => options.login = Some("-l"),
                    Some(ShortOption::Stdin) => options.stdin = true,
                    Some(ShortOption::DumpStrings) => dump_strings = true,
                    Some(ShortOption::Interactive) => options.interactive = enabled,
                    Some(ShortOption::NoExec) => options.noexec = enabled,
                    Some(ShortOption::Privileged) => options.privileged = enabled,
                    Some(ShortOption::Verbose) => options.verbose = enabled,
                    Some(ShortOption::Named(list)) => {
                        // A missing name prints settings and leaves the shell running.
                        let Some(value) = argv.get(next) else {
                            continue;
                        };
                        next += 1;
                        let Some(name) = value.as_literal() else {
                            options.uncertain = true;
                            options
                                .boundaries
                                .push(format!("Bash -{letter} option name"));
                            continue;
                        };
                        let setting = match list {
                            NamedList::Set => named_set_option(name, bash32),
                            NamedList::Shopt => named_shopt_option(name, bash32),
                        };
                        match setting {
                            Some(NamedOption::NoExec) => options.noexec = enabled,
                            Some(NamedOption::Verbose) => {
                                options.verbose = enabled;
                                options.set_letters.insert('v', enabled);
                            }
                            Some(NamedOption::Privileged) => options.privileged = enabled,
                            Some(NamedOption::Posix) => options.posix = Some(enabled),
                            Some(NamedOption::SetLetter(flag)) => {
                                options.set_letters.insert(flag, enabled);
                            }
                            Some(NamedOption::Shopt(known, mode)) => {
                                options.shopts.insert(known, enabled);
                                let represented = match mode {
                                    ShoptMode::Modeled => true,
                                    // The shell parser supports extended glob syntax.
                                    ShoptMode::WhenEnabled => enabled,
                                    ShoptMode::Boundary => false,
                                };
                                if !represented {
                                    options
                                        .boundaries
                                        .push(format!("Bash {}O {name} mode", &prefix[..1]));
                                }
                            }
                            Some(NamedOption::Boundary) => {
                                options.boundaries.push(format!("Bash -o {name} mode"));
                            }
                            Some(NamedOption::Silent) => {}
                            None => options.rejected_values.push(format!(
                                "Bash {}{letter} rejects option name {name}",
                                &prefix[..1]
                            )),
                        }
                    }
                    Some(ShortOption::Boundary) => {
                        options
                            .boundaries
                            .push(format!("Bash {}{letter} mode", &prefix[..1]));
                    }
                    Some(ShortOption::Plain) => {}
                    None => rejected = true,
                }
            }
            if rejected {
                options.rejected.push((index as u32, prefix.into()));
            }
            index = next;
        }
        options.end = index;
        // Both readers ignore noexec in interactive shells. Dump mode sets
        // noexec after all short options, even after +n.
        options.noexec = (options.noexec || dump_strings) && !options.interactive;
        options.pretty_print &= !options.interactive;
        options
    }
}
