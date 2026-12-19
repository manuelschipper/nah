//! Shell properties preserve resource evidence in the plan's expression tree.

use super::ResourceExpr;

impl ResourceExpr {
    /// Refer to the runtime PID by its background launch node in the plan.
    pub fn background_pid(launch: crate::ExecutionNodeRef) -> Self {
        Self::Property {
            base: Box::new(Self::Literal {
                value: launch.0.to_string(),
            }),
            name: "shell.background_pid".into(),
        }
    }

    /// A shell job operand can address its process group under job control.
    pub fn background_job(launch: crate::ExecutionNodeRef) -> Self {
        Self::Property {
            base: Box::new(Self::background_pid(launch)),
            name: "shell.background_job".into(),
        }
    }

    /// Recover the launch node from a shell job operand that selects its process group.
    pub fn selected_background_job(&self) -> Option<crate::ExecutionNodeRef> {
        match self {
            Self::Property { base, name } if name == "shell.background_job" => {
                base.background_launch()
            }
            _ => None,
        }
    }

    /// Recover the launch node encoded in a shell background PID expression.
    pub fn background_launch(&self) -> Option<crate::ExecutionNodeRef> {
        let Self::Property { base, name } = self else {
            return None;
        };
        match base.as_ref() {
            Self::Literal { value } if name == "shell.background_pid" => {
                value.parse().ok().map(crate::ExecutionNodeRef)
            }
            _ => None,
        }
    }

    /// Output of a shell capture that reads an unchanged call-entry file.
    pub fn captured_file_bytes(path: String) -> Self {
        Self::Property {
            base: Box::new(Self::Literal { value: path }),
            name: "shell.captured_file_bytes".into(),
        }
    }

    /// Recover the path whose call-entry bytes a shell capture represents.
    pub fn captured_file_path(&self) -> Option<&str> {
        let Self::Property { base, name } = self else {
            return None;
        };
        match base.as_ref() {
            Self::Literal { value } if name == "shell.captured_file_bytes" => Some(value),
            _ => None,
        }
    }

    /// The filename selected by a shell expansion with an established binding.
    /// Its bytes can be tracked between uses even when its pathname is unknown.
    pub fn is_bound_shell_path(&self) -> bool {
        matches!(self, Self::Property { name, .. } if name == "shell.path")
    }

    /// The path text of a bound shell path, for comparing it like a pathname
    /// with another bound shell path: the same text names the same file, and
    /// a text below another's names a file inside that directory. Each unread
    /// expansion is one opaque fragment, and the text never shares a prefix
    /// with a concrete path, so a bound path is never compared with one.
    pub fn bound_shell_path_text(&self, platform: crate::PathPlatform) -> Option<String> {
        let Self::Property { base, name } = self else {
            return None;
        };
        let Self::Join { parts } = base.as_ref() else {
            return None;
        };
        if name != "shell.path" {
            return None;
        }
        let mut text = String::from(BOUND_SHELL_PATH_START);
        for (index, part) in parts.iter().enumerate() {
            match part {
                // The directory the expansion was resolved against.
                Self::Concrete {
                    identity: crate::ResourceIdentity::FsPath { path },
                } if index == 0 => {
                    text.push_str(path.trim_end_matches('/'));
                    text.push('/');
                }
                Self::Concrete {
                    identity: crate::ResourceIdentity::FsPath { path },
                } => text.push_str(path),
                Self::Literal { value } => text.push_str(value),
                Self::Property { base, name } if name == "shell.expansion" => {
                    let Self::Parameter { name } = base.as_ref() else {
                        return None;
                    };
                    text.push(BOUND_SHELL_EXPANSION);
                    text.push_str(name);
                    text.push(BOUND_SHELL_EXPANSION);
                }
                _ => return None,
            }
        }
        Some(super::path_comparison_text(&text, platform).into_owned())
    }

    /// The glob, in [`Self::bound_shell_path_text`] terms, of a write to a
    /// pattern under a bound shell directory, such as an extraction into it.
    pub fn bound_shell_path_glob(&self, platform: crate::PathPlatform) -> Option<String> {
        let Self::Join { parts } = self else {
            return None;
        };
        let [
            directory,
            Self::Pattern {
                pattern: crate::ResourcePattern::FsPath { glob, .. },
            },
        ] = parts.as_slice()
        else {
            return None;
        };
        let mut text = String::new();
        for c in directory.bound_shell_path_text(platform)?.chars() {
            if matches!(c, '*' | '?' | '[' | ']' | '\\') {
                text.push('\\');
            }
            text.push(c);
        }
        let glob = super::path_comparison_text(glob, platform);
        Some(format!("{}/{glob}", text.trim_end_matches('/')))
    }
}

impl ResourceExpr {
    /// Output of a program its model knows prints one path segment whose
    /// bytes Nah does not know, such as `uname -m`: never empty, no `/`,
    /// whitespace or pattern character, and not starting with `.`. Joined
    /// after a directory it names one entry of that directory. Its base has
    /// no family, so it may stand in a resource of any domain.
    pub fn printed_segment() -> Self {
        Self::Property {
            base: Box::new(Self::Unresolved {
                family: super::ResourceFamily::new("value"),
            }),
            name: "printed_segment".into(),
        }
    }

    /// Whether this is [`Self::printed_segment`].
    pub fn is_printed_segment(&self) -> bool {
        *self == Self::printed_segment()
    }

    /// Output of a listing such as `ls DIR`: entry names one per line, each
    /// with no `/` and never `.` or `..`, possibly holding blanks or pattern
    /// characters and, when `hidden`, starting with `.`.
    pub fn printed_entry_names(hidden: bool) -> Self {
        Self::Property {
            base: Box::new(Self::Unresolved {
                family: super::ResourceFamily::new("value"),
            }),
            name: if hidden {
                "printed_entry_names_with_hidden"
            } else {
                "printed_entry_names"
            }
            .into(),
        }
    }

    /// Whether this is [`Self::printed_entry_names`], and whether its names
    /// may start with `.`.
    pub fn printed_entry_names_hidden(&self) -> Option<bool> {
        [false, true]
            .into_iter()
            .find(|hidden| *self == Self::printed_entry_names(*hidden))
    }

    /// Output of a shell printer (`echo`, `printf`) for a pathname-expansion
    /// word: the entries matching `glob` (or `glob` itself when nothing
    /// matches and `nullglob` is off). For a relative pattern, `cwd` records
    /// the producer's working directory so a consumer carries the pattern only
    /// when it runs in that same directory. Kept distinct from
    /// [`ResourceExpr::Literal`] so non-script consumers do not treat the
    /// pattern spelling as literal text.
    pub fn printed_pattern(glob: String, cwd: Option<String>) -> Self {
        let base = match cwd {
            Some(cwd) if !glob.starts_with('/') => Self::Join {
                parts: vec![Self::Literal { value: glob }, Self::Literal { value: cwd }],
            },
            _ => Self::Literal { value: glob },
        };
        Self::Property {
            base: Box::new(base),
            name: "shell.printed_pattern".into(),
        }
    }

    /// The glob pattern and optional producer working directory of a
    /// [`Self::printed_pattern`].
    pub fn printed_pattern_parts(&self) -> Option<(&str, Option<&str>)> {
        let Self::Property { base, name } = self else {
            return None;
        };
        if name != "shell.printed_pattern" {
            return None;
        }
        match base.as_ref() {
            Self::Literal { value } => Some((value.as_str(), None)),
            Self::Join { parts } => match parts.as_slice() {
                [Self::Literal { value: glob }, Self::Literal { value: cwd }] => {
                    Some((glob.as_str(), Some(cwd.as_str())))
                }
                _ => None,
            },
            _ => None,
        }
    }

    /// The directory of an entry whose name is one path segment Nah cannot
    /// read, such as `$(basename "$url")` in the working directory.
    pub fn unread_entry_directory(&self) -> Option<&str> {
        match self {
            Self::Join { parts } => match parts.as_slice() {
                [
                    Self::Concrete {
                        identity: crate::ResourceIdentity::FsPath { path },
                    },
                    Self::Property { name, .. },
                ] if name == "basename" => Some(path),
                _ => None,
            },
            _ => None,
        }
    }
}

// Neither character can appear in a concrete path's first byte or in an
// expansion key, so bound path texts compare only with each other.
const BOUND_SHELL_PATH_START: char = '\u{1}';
const BOUND_SHELL_EXPANSION: char = '\u{2}';
