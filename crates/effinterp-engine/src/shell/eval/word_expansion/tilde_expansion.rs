//! Where a tilde prefix can expand and which home or directory stack entry it names.

use effinterp_proto::{BoundaryClass, BoundaryReason, ResourceExpr, ResourceIdentity};

use crate::builder::{PlanBuilder, ScriptInterpreter};
use crate::shell::lex::{Seg, ShellSpan, WordTok};
use crate::shell::shell_env::ShellEnv;
use crate::shell::{Shell, VariableExpansion, parse};
use crate::word::{Word, WordPart};

use super::WordConversion;
use super::pathname_expansion::has_pathname_pattern_syntax;

impl Shell<'_> {
    /// A tilde prefix ends before the first unquoted slash or colon.
    /// A quote or expansion inside the prefix leaves it as written.
    pub(super) fn expand_tilde_prefix(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        tok: &WordTok,
        i: usize,
        text: &str,
        conversion: &mut WordConversion,
    ) -> bool {
        let WordConversion {
            parts,
            assign_nodes,
            alts,
            unresolved_default_override,
            producers,
            ..
        } = conversion;
        // The prefix runs to the first unquoted `/`, or `:`
        // where the word assigns. One that runs on into the next
        // segment holds quoted text or an expansion, so it stays
        // as written: `~"x"/y`.
        if text.starts_with('~') && opens_tilde_prefix(tok, i) && tilde_prefix_closes(tok, i) {
            let rest = &text[1..];
            let user = rest.split(['/', ':']).next().unwrap();
            // The host account database answers `~user` only
            // for shells that run on that host. A user it has no
            // entry for leaves the word as written. Bash reads
            // the directory stack first: `~+`, `~-` and `~N`,
            // `~+N`, `~-N`.
            let host_context = self.nest.context.filter(|_| builder.is_host_realm());
            let directory_stack = user
                .strip_prefix(['+', '-'])
                .unwrap_or(user)
                .bytes()
                .all(|byte| byte.is_ascii_digit());
            if !user.is_empty()
                && directory_stack
                && let Some(expansion) =
                    self.directory_stack_tilde(builder, env, user, tok.span, rest == user)
            {
                parts.extend(expansion.parts);
                assign_nodes.extend(expansion.assign_nodes);
                *unresolved_default_override |= expansion.unresolved_default_override;
                alts.extend(expansion.alts);
                producers.extend(expansion.producers);
                let tail = &rest[user.len()..];
                if !tail.is_empty() {
                    parts.push(if has_pathname_pattern_syntax(tail) {
                        WordPart::Glob(tail.to_string())
                    } else {
                        WordPart::Literal(tail.to_string())
                    });
                }
                return true;
            }
            if !user.is_empty()
                && !directory_stack
                && !host_context.is_some_and(|context| context.absent_users.contains(user))
            {
                if let Some(home) = host_context.and_then(|context| context.user_homes.get(user)) {
                    parts.push(WordPart::Literal(format!("{home}{}", &rest[user.len()..])));
                    return true;
                }
                self.opaque_resource_boundary(
                    builder,
                    BoundaryReason::UNRESOLVED_SOURCE,
                    BoundaryClass::Unresolved,
                    Some(ResourceExpr::Concrete {
                        identity: ResourceIdentity::UserHome {
                            user: user.to_owned(),
                        },
                    }),
                    &format!("tilde expansion requires the passwd home for user {user:?}"),
                    tok.span,
                );
                parts.push(WordPart::Unknown);
                return true;
            }
            if rest.is_empty() || rest.starts_with('/') || rest.starts_with(':') {
                if let Some(producer) = self.record_environment_read(builder, env, "HOME", tok.span)
                {
                    producers.push(producer);
                }
                if !self.nest.tracks_host_context_environment()
                    && !self.nest.independent_environment.get()
                {
                    parts.push(WordPart::Env("HOME".to_string()));
                } else if env.unset.contains("HOME") {
                    parts.extend(
                        self.home_alternatives(builder, Word::new(vec![WordPart::Unknown]))
                            .parts,
                    );
                    assign_nodes.extend(env.unexported_nodes.get("HOME").copied());
                } else if env.vars.contains_key("HOME") {
                    let expansion =
                        self.expand_variable(builder, env, "HOME", tok.span, rest.is_empty());
                    parts.extend(expansion.parts);
                    assign_nodes.extend(expansion.assign_nodes);
                    *unresolved_default_override |= expansion.unresolved_default_override;
                    alts.extend(expansion.alts);
                    producers.extend(expansion.producers);
                } else {
                    parts.push(WordPart::Env("HOME".to_string()));
                }
                if !rest.is_empty() {
                    parts.push(if has_pathname_pattern_syntax(rest) {
                        WordPart::Glob(rest.to_string())
                    } else {
                        WordPart::Literal(rest.to_string())
                    });
                }
                return true;
            }
        }
        false
    }

    /// What a directory stack tilde prefix names in the walk's shell. Bash
    /// and zsh read it from the directory stack (`bash_directory_stack_tilde`).
    /// Dash and ash read it as a user name, which stays unknown. Another
    /// shell, such as `sh`, may be either (dash, or bash as macOS's `sh` is),
    /// so the word is either reading.
    fn directory_stack_tilde(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        prefix: &str,
        span: ShellSpan,
        lone: bool,
    ) -> Option<VariableExpansion> {
        use super::super::directory_change::{DirectoryStackTildes, directory_stack_tildes};
        let reads_stack = directory_stack_tildes(builder);
        let stack = match reads_stack {
            DirectoryStackTildes::No => None,
            _ => self.bash_directory_stack_tilde(builder, env, prefix, span, lone),
        };
        if reads_stack == DirectoryStackTildes::Yes {
            return stack;
        }
        self.opaque_boundary(
            builder,
            BoundaryReason::UNRESOLVED_SOURCE,
            BoundaryClass::Unresolved,
            "the shell may read a directory stack tilde as a user name",
            span,
        );
        let unknown = Word::new(vec![WordPart::Unknown]);
        let mut expansion = stack.unwrap_or_else(|| VariableExpansion {
            shell_file_binding: None,
            parts: vec![WordPart::Literal(format!("~{prefix}"))],
            assign_nodes: Vec::new(),
            alts: Vec::new(),
            unresolved_default_override: false,
            producers: Vec::new(),
        });
        expansion.alts.clear();
        expansion.parts = match reads_stack {
            DirectoryStackTildes::No => unknown.parts,
            _ => vec![WordPart::Union(vec![
                Word::new(std::mem::take(&mut expansion.parts)),
                unknown,
            ])],
        };
        Some(expansion)
    }

    /// What a directory stack tilde prefix names in bash: `~+` is `$PWD`,
    /// `~-` is `$OLDPWD`, `~N` and `~+N` the stack's entry N counted from its
    /// top, the cwd, and `~-N` the entry N counted from its bottom. `None`
    /// where bash leaves the word as written: `~-` with OLDPWD unset, or an
    /// entry past the stack's end. `lone` is whether the prefix is the whole
    /// word.
    fn bash_directory_stack_tilde(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        prefix: &str,
        span: ShellSpan,
        lone: bool,
    ) -> Option<VariableExpansion> {
        let (from_bottom, index) = match prefix {
            "+" => return Some(self.expand_variable(builder, env, "PWD", span, lone)),
            "-" => {
                return (self.parameter_is_set(env, "OLDPWD", None, false) != Some(false))
                    .then(|| self.expand_variable(builder, env, "OLDPWD", span, lone));
            }
            _ => match prefix.strip_prefix('-') {
                Some(index) => (true, index),
                None => (false, prefix.trim_start_matches('+')),
            },
        };
        let index = index.parse::<usize>().ok()?;
        let entry = |part| VariableExpansion {
            shell_file_binding: None,
            parts: vec![part],
            assign_nodes: Vec::new(),
            alts: Vec::new(),
            unresolved_default_override: false,
            producers: Vec::new(),
        };
        let unknown = |builder: &mut PlanBuilder| {
            self.opaque_boundary(
                builder,
                BoundaryReason::UNRESOLVED_SOURCE,
                BoundaryClass::Unresolved,
                "the directory stack entry a tilde names is unknown",
                span,
            );
            Some(entry(WordPart::Unknown))
        };
        // zsh's `PUSHD_MINUS` swaps what `~+N` and `~-N` count from; `~N`
        // always counts from the top.
        let signed = prefix.starts_with(['+', '-']);
        use crate::shell::working_directory::StackTail;
        let stack = &env.dir_stack;
        if signed && super::super::directory_change::may_be_zsh(builder)
            || from_bottom && stack.tail != StackTail::Complete
            || stack.tail.last_entry_may_be_absent() && index == stack.entries.len()
        {
            return unknown(builder);
        }
        let depth = stack.entries.len() + 1;
        if index >= depth {
            return if stack.tail == StackTail::Unknown {
                unknown(builder)
            } else {
                None
            };
        }
        match if from_bottom {
            depth - 1 - index
        } else {
            index
        } {
            0 => Some(self.expand_variable(builder, env, "PWD", span, lone)),
            position => match stack.entries[position - 1].clone() {
                Some(directory) => Some(entry(WordPart::Literal(directory))),
                None => unknown(builder),
            },
        }
    }
}

/// Whether the arguments of the command `toks` spell get a tilde expanded
/// after the `=` of a word shaped like an assignment (`dd of=~/x`,
/// `export D=~`). A declaration builtin's operands get it in every shell.
/// Other commands' get it only in bash outside its POSIX mode, so not where
/// the shell is named as `sh` (macOS's is bash in POSIX mode), dash, ash or
/// zsh, nor where bash may be in POSIX mode; a shell Nah cannot name may be
/// bash. `[[` operands are not a command's arguments.
pub(super) fn expands_assignment_tilde(
    builder: &PlanBuilder,
    env: &ShellEnv,
    toks: &[WordTok],
) -> bool {
    let head = toks.first().and_then(parse::unquoted_literal_text);
    // Bash keys POSIX mode on the variable being present, even when empty.
    let posix = env.posix_mode
        || env.vars.contains_key("POSIXLY_CORRECT") && !env.unset.contains("POSIXLY_CORRECT");
    match head.as_deref() {
        Some("export" | "readonly" | "declare" | "typeset" | "local") => true,
        Some("[[") => false,
        _ => {
            !posix
                && !matches!(
                    builder.script_interpreter(),
                    ScriptInterpreter::Program("sh" | "dash" | "ash" | "zsh")
                )
        }
    }
}

/// `NAME=~...` (or `NAME+=~...`) split after its `=`, so the tilde starts a
/// segment of its own, which `opens_tilde_prefix` reads as a tilde prefix.
pub(super) fn split_assignment_tilde(tok: &WordTok) -> Option<WordTok> {
    let assignment = parse::split_shell_assignment(tok)?;
    let Some(Seg::Literal {
        text,
        quoted: false,
    }) = assignment.value.segs.first()
    else {
        return None;
    };
    if !text.starts_with('~') {
        return None;
    }
    let Some(Seg::Literal { text: whole, .. }) = tok.segs.first() else {
        return None;
    };
    let mut segs = vec![Seg::Literal {
        text: whole[..whole.len() - text.len()].to_string(),
        quoted: false,
    }];
    segs.extend(assignment.value.segs);
    Some(WordTok {
        segs,
        span: tok.span,
    })
}

/// Whether segment `i` of `tok` is where a tilde prefix may start: the word's
/// first, or the one right after an assignment-shaped `NAME=` that
/// `split_assignment_tilde` split off. The lexer joins adjacent unquoted
/// literal text, so only that split leaves `NAME=` a segment of its own.
fn opens_tilde_prefix(tok: &WordTok, i: usize) -> bool {
    i == 0
        || i == 1
            && matches!(
                &tok.segs[0],
                Seg::Literal { text, quoted: false }
                    if text.ends_with('=')
                        && parse::split_shell_assignment(&WordTok {
                            segs: vec![tok.segs[0].clone()],
                            span: tok.span,
                        })
                        .is_some_and(|assignment| assignment.value.segs.is_empty())
            )
}

/// Whether the tilde prefix that segment `i` of `tok` starts ends before any
/// quoted text or expansion: at the first `/` or `:` of unquoted literal
/// text, or at the end of the word. Brace expansion can leave unquoted
/// literal segments side by side, which read as one.
fn tilde_prefix_closes(tok: &WordTok, i: usize) -> bool {
    for seg in &tok.segs[i..] {
        match seg {
            Seg::Literal {
                text,
                quoted: false,
            } if text.contains(['/', ':']) => return true,
            Seg::Literal { quoted: false, .. } => {}
            _ => return false,
        }
    }
    true
}
