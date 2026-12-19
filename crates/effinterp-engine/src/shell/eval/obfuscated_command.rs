//! Obfuscated command: a program name the shell computes at run time
//! instead of one the source spells (`$(echo cm0= | base64 -d) -rf /`). States
//! the hidden program effect that `exec-obfuscated` matches, and the code
//! execution of a head computed from data (`$l` read off a socket).

use effinterp_proto::{
    AttrValue, Effect, ExecutionNodeRef, Modality, Operation, ProvenanceKind, ProvenanceRef,
    ResourceExpr, ResourceIdentity,
};

use crate::builder::{PlanBuilder, ScriptInterpreter};
use crate::paths::process_identity_with_cwd;
use crate::shell::captured_file::external_program;
use crate::shell::lex::{Op, RedirKind, Seg, ShellSpan, Tok, WordTok};
use crate::shell::parse::{ShellItem, ShellSimpleCommand};
use crate::shell::shell_env::ShellEnv;
use crate::shell::{CapturedName, Converted, Shell, WordExpansions, lex, parse};
use crate::word::{Word, WordPart};

use super::command_substitution::heredoc_body_expands;
use super::simple_command::substituted_head;
use super::variable_binding::captured_literal;
use super::variable_binding::transparent_writes::variable_definitely_transparent;
use super::word_expansion::field_splitting::{
    effective_ifs, ifs_joined_fields, split_ifs_fields, splits_substitution_output,
};

impl Shell<'_> {
    /// State the hidden program effect when the command head is computed rather
    /// than spelled: a transformed or word-split parameter, a glob, or a command
    /// substitution that hides the name it produces.
    pub(super) fn emit_obfuscated_command_effect(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        cmd: &ShellSimpleCommand,
        variants: &[Vec<Converted>],
    ) {
        let transformed_head = matches!(
            cmd.words[0].segs.as_slice(),
            [Seg::Param {
                transform: Some(_),
                ..
            }]
        );
        // A head split on a custom IFS, from a variable or from a
        // substitution's output (`IFS=:; $(printf 'git:reset')`).
        let custom_split_head = match cmd.words[0].segs.as_slice() {
            [
                Seg::Env {
                    name,
                    quoted: false,
                },
            ] => effective_ifs(env).is_some_and(|ifs| {
                ifs != " \t\n"
                    && env
                        .vars
                        .get(name)
                        .and_then(|entry| entry.value.as_deref())
                        .is_some_and(|value| split_ifs_fields(value, &ifs).len() > 1)
            }),
            _ => {
                splits_substitution_output(&cmd.words[0], env)
                    && effective_ifs(env).is_some_and(|ifs| ifs != " \t\n")
            }
        };
        let heads = || variants.iter().filter_map(|variant| variant.first());
        // Pathname expansion of an unquoted variable selects the program from
        // whichever files match, as `TOOL='r*'; $TOOL` does.
        let glob_head = matches!(
            cmd.words[0].segs.as_slice(),
            [Seg::Env { quoted: false, .. }]
        ) && heads()
            .any(|head| matches!(head.word.parts.as_slice(), [WordPart::Glob(_)]));
        // `rm${IFS}-rf${IFS}/` splits the program out of one word, under the
        // default or a custom IFS.
        let ifs_joined_head =
            effective_ifs(env).is_some_and(|ifs| ifs_joined_fields(&cmd.words[0], &ifs).is_some());
        // A command substitution prints the program name, as `$(rev <<< mr)`
        // does, whether or not its output is recovered. A transparent producer
        // (`echo`, `printf`, `cat`) passes a source-visible literal through and
        // does not conceal the name. But an unquoted substitution at the head
        // also undergoes field splitting and pathname/brace expansion: even a
        // transparent producer whose output (`r*`, `a b`) does not survive as a
        // single proven literal hides the real program, so it stays marked.
        // A substitution that prints only part of the name (`g$(rev <<< ti)`,
        // `$prefix$(cat suffix)`) conceals it the same way. One before the
        // last `/`, which a literal or a definite variable spells, only picks
        // the directory (`"$(git rev-parse --show-toplevel)/scripts/test.sh"`)
        // when it stays one field: quoted, recovered, or a modeled path query.
        // Unquoted, other output may split into another program and its
        // arguments. A pattern in the head lets the files it matches choose
        // the program.
        let head_segs = cmd.words[0].segs.as_slice();
        let spliced_head = head_segs.iter().all(|seg| {
            matches!(
                seg,
                Seg::CommandSub { .. } | Seg::Literal { .. } | Seg::Env { .. }
            )
        });
        let definite_text = |seg: &Seg| match seg {
            Seg::Literal { text, .. } => Some(text.clone()),
            Seg::Env { name, .. } => env
                .reference_target(name)
                .and_then(|name| env.vars.get(&name))
                .and_then(|entry| entry.value.clone()),
            _ => None,
        };
        let name_start = head_segs
            .iter()
            .rposition(|seg| definite_text(seg).is_some_and(|text| text.contains('/')))
            .unwrap_or(0);
        let recovered_head = heads().all(|head| {
            !head
                .word
                .parts
                .iter()
                .any(|part| matches!(part, WordPart::Unknown))
        });
        let pattern_in_head = head_segs.iter().any(|seg| {
            matches!(seg, Seg::Literal { .. })
                && !crate::shell::is_fixed_literal_segment_at(
                    seg,
                    WordExpansions::PATHNAME_ONLY,
                    false,
                    false,
                )
        });
        let proved_paths = proved_head_paths(builder, env, &cmd.words[0], variants);
        let proved_head = proved_paths.is_some_and(|paths| {
            heads().all(|head| {
                head.word
                    .as_literal()
                    .is_some_and(|path| paths.iter().any(|candidate| candidate == path))
            })
        });
        let substituted_name = !proved_head
            && spliced_head
            && head_segs
                .iter()
                .any(|seg| matches!(seg, Seg::CommandSub { .. }))
            && (pattern_in_head
                || head_segs.iter().enumerate().any(|(index, seg)| match seg {
                    Seg::CommandSub { source, .. }
                        if unmodeled_printer(self, builder, env, source).is_some() =>
                    {
                        false
                    }
                    Seg::CommandSub { quoted: true, .. } if index < name_start => false,
                    Seg::CommandSub { source, .. } if index < name_start => {
                        !recovered_head && !prints_one_path(source)
                    }
                    Seg::CommandSub { source, quoted, .. } => {
                        substitution_hides_name(source, *quoted)
                            || (!quoted
                                && substituted_head(&cmd.words[0])
                                && heads().any(|head| head.word.as_literal().is_none()))
                    }
                    _ => false,
                }));
        // A lone variable holding a value captured from a name-hiding
        // substitution stays hidden after assignment. A literal PATH query
        // spells its program when expansion still passes the observed path as
        // one command word.
        let unproved_variable = match head_segs {
            [Seg::Env { name, .. }] if !proved_head => env
                .reference_target(name)
                .and_then(|name| env.vars.get(&name))
                .filter(|entry| !variable_definitely_transparent(entry, false)),
            _ => None,
        };
        let captured_value_head =
            unproved_variable.is_some_and(|entry| entry.captured_name != CapturedName::Visible);
        // A literal pattern spelled as the command name also leaves the
        // program to whichever files match, as `r? -rf /` does. A lone `[`
        // is the test builtin, not a bracket expression.
        let literal_head = parse::unquoted_literal_text(&cmd.words[0]).is_some_and(|name| {
            let bracket = name
                .find('[')
                .is_some_and(|open| name[open + 1..].find(']').is_some_and(|close| close > 0));
            name.contains(['*', '?']) || bracket
        });
        let has_literal_head = heads().any(|head| head.word.as_literal().is_some());
        let accepts_computed_value = unproved_variable.is_some()
            || matches!(head_segs, [Seg::Positional { .. } | Seg::AllArgs { .. }]);
        let request_value_head = accepts_computed_value
            .then(|| heads().find_map(|head| builder.request_computation(&head.assign_nodes)))
            .flatten();
        let marked = glob_head
            || literal_head
            || substituted_name
            || captured_value_head
            || request_value_head.is_some()
            || ((transformed_head || custom_split_head || ifs_joined_head) && has_literal_head);
        if !marked {
            return;
        }
        self.emit_hidden_program_effect(builder, env, cmd.words[0].span, request_value_head);
    }

    /// A command whose program comes from data the walk followed into its
    /// head (`cat <&5 | while read l; do $l; done`) runs that data as a
    /// command line, as `eval "$l"` would: state the execution and feed it
    /// the data, so a head read off a connection runs that connection's code.
    pub(super) fn emit_data_command_effect(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        cmd: &ShellSimpleCommand,
        variants: &[Vec<Converted>],
    ) {
        let producers = variants
            .iter()
            .filter_map(|variant| variant.first())
            .filter(|head| head.word.as_literal().is_none())
            .flat_map(|head| head.producers.iter().cloned())
            // A program named by an inherited variable (`${SUDO:-} rm`,
            // `$EDITOR`) is the user's configuration, not data.
            .filter(|producer| {
                let effects = builder.pending_flow_stage_effects(producer.stage);
                effects.is_empty()
                    || !effects.iter().all(|effect| {
                        builder.effect_operation(*effect as usize) == Some("environment.read")
                    })
            })
            .collect::<Vec<_>>();
        if producers.is_empty() {
            return;
        }
        let start = builder.effects_len();
        let node = self.span_node(builder, cmd.words[0].span);
        builder.effect(Effect {
            request_assurance: effinterp_proto::RequestAssurance::Conservative,
            id: Default::default(),
            operation: Operation::new("process.code_execution"),
            resource: ResourceExpr::Concrete {
                identity: process_identity_with_cwd(
                    &[Word::literal("sh")],
                    env.cwd_resource.clone(),
                ),
            },
            attributes: [("source".into(), AttrValue::String("argument".into()))].into(),
            modality: Modality::May,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: ExecutionNodeRef(0),
            provenance: vec![node],
        });
        self.wire_code_producers(builder, cmd.span, None, &producers, start, start + 1, false);
    }

    /// The exact code execution `exec-obfuscated` matches: a program the
    /// shell computes at run time rather than one the source spells.
    pub(in crate::shell) fn emit_hidden_program_effect(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        span: ShellSpan,
        request_value: Option<ProvenanceRef>,
    ) {
        let source = self.span_node(builder, span);
        let mut origins = vec![source];
        origins.extend(request_value.filter(|value| *value != source));
        let node = builder.node(
            ProvenanceKind::ModelApplication {
                model: "shell/obfuscated-command@v0".into(),
            },
            &origins,
        );
        let authored = request_value.is_some() || builder.source_from_subject(Some(source));
        let mut attributes = builder.computed_command_attributes(authored, source);
        attributes.insert("source".into(), AttrValue::String("argument".into()));
        builder.effect(Effect {
            request_assurance: effinterp_proto::RequestAssurance::Exact,
            id: Default::default(),
            operation: Operation::new("process.code_execution"),
            resource: ResourceExpr::Concrete {
                identity: process_identity_with_cwd(
                    &[Word::literal("sh")],
                    env.cwd_resource.clone(),
                ),
            },
            attributes,
            modality: Modality::May,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: ExecutionNodeRef(0),
            provenance: vec![node],
        });
    }
}

/// The complete head spellings proved by a lookup or exhaustive literal
/// assignments, when each spelling stays one command word.
pub(super) fn proved_head_paths(
    builder: &PlanBuilder,
    env: &ShellEnv,
    token: &WordTok,
    variants: &[Vec<Converted>],
) -> Option<Vec<String>> {
    let (mut paths, quoted) = match token.segs.as_slice() {
        [Seg::Env { name, quoted }] => {
            let entry = env.vars.get(&env.reference_target(name)?)?;
            if entry.unresolved_default_override {
                return None;
            }
            let paths = if let Some((word, CapturedName::ObservedPathLookup)) =
                entry.assigned_word(builder, &env.chain_held)
            {
                lookup_output_paths(word)?
            } else if entry.captured_name == CapturedName::ObservedPathLookup
                && entry.word_condition.is_none()
            {
                match &entry.value {
                    Some(path) => vec![path.clone()],
                    None => lookup_output_paths(entry.word.as_ref()?)?,
                }
            } else if let Some(word) = entry.word_in_condition(builder)
                && matches!(word.parts.as_slice(), [WordPart::Union(words)]
                    if words.iter().all(|word| word.as_literal().is_some()))
                && variable_definitely_transparent(entry, true)
            {
                lookup_output_paths(word)?
            } else {
                return None;
            };
            (paths, *quoted)
        }
        [Seg::CommandSub { quoted, .. }] => {
            let mut paths = Vec::new();
            for variant in variants {
                let head = variant.first()?;
                if head.captured_name != CapturedName::ObservedPathLookup {
                    return None;
                }
                paths.extend(lookup_output_paths(&head.word)?);
            }
            (paths, *quoted)
        }
        _ => return None,
    };
    paths.sort_unstable();
    paths.dedup();
    (!paths.is_empty()
        && variants
            .iter()
            .all(|variant| variant.first().is_some_and(|head| head.span == token.span))
        && (quoted
            || effective_ifs(env).is_some_and(|ifs| {
                paths.iter().all(|path| {
                    !path.is_empty()
                        && !path.chars().any(|c| ifs.contains(c))
                        && !path.contains(['*', '?', '['])
                })
            })))
    .then_some(paths)
}

/// Whether a substitution is a path query whose output is one directory the
/// environment supplies rather than text the source chooses.
fn prints_one_path(source: &str) -> bool {
    let lexed = lex::lex(source);
    if lexed.error.is_some() {
        return false;
    }
    let items = parse::parse_shell_items(&lexed.toks, source.len() as u32);
    let [
        ShellItem::Pipeline {
            cmds,
            short_circuit: None,
            ..
        },
    ] = items.as_slice()
    else {
        return false;
    };
    let [cmd] = cmds.as_slice() else {
        return false;
    };
    if !cmd.assignments.is_empty() || !cmd.redirs.is_empty() {
        return false;
    }
    if let Some((name, arguments)) = cmd.words.split_first()
        && let Some(name) = parse::unquoted_literal_text(name)
        && crate::program_roles::folder_printer::prints_path(
            &name,
            arguments.iter().map(parse::unquoted_literal_text),
        )
    {
        return true;
    }
    let Some(words) = cmd
        .words
        .iter()
        .map(|word| parse::unquoted_literal_text(word).map(Word::literal))
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    // `dirname` of a literal is that literal text, which expansion already
    // recovered when it stays one field.
    crate::models::coreutils::coreutils_stdout_value(&words, None).is_some_and(|value| {
        !matches!(value, ResourceExpr::Literal { .. }) && source_text_stays_one_field(&value)
    })
}

/// Whether every piece of text the source supplied to a modeled path (the
/// operand of `realpath 'a b'`) is free of whitespace and pattern characters.
fn source_text_stays_one_field(value: &ResourceExpr) -> bool {
    let one_field = |text: &str| !text.contains([' ', '\t', '\n', '*', '?', '[']);
    match value {
        ResourceExpr::Literal { value } => one_field(value),
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => one_field(path),
        ResourceExpr::Property { base, .. } => source_text_stays_one_field(base),
        ResourceExpr::Join { parts } => parts.iter().all(source_text_stays_one_field),
        ResourceExpr::Parameter { .. } => true,
        _ => false,
    }
}

/// Whether a substitution is a PATH lookup of one literal program name
/// (`command -v NAME`, `which NAME` or `type -P NAME`, also through a bare
/// `env`) whose output `value` the engine resolved to a program named NAME
/// on PATH. A script that runs that value runs the program the source
/// spells. A NAME that is computed, a path or a pattern, a lookup a shell
/// function or alias answers, and a lookup the engine could not resolve all
/// stay a computation.
pub(super) fn resolved_path_lookup(
    shell: &Shell<'_>,
    builder: &mut PlanBuilder,
    source: &str,
    env: &ShellEnv,
    value: &Word,
) -> bool {
    let lexed = lex::lex(source);
    if lexed.error.is_some() {
        return false;
    }
    let items = parse::parse_shell_items(&lexed.toks, source.len() as u32);
    if items.len() > 1 {
        let Some(expected) = path_lookup_chain(shell, builder, env, &lexed.toks, &items) else {
            return false;
        };
        let Some(outputs) = lookup_output_paths(value) else {
            return false;
        };
        let expected = lookup_output_paths(&Word::new(vec![WordPart::Value(expected)]));
        return expected.is_some_and(|expected| {
            outputs.iter().all(|path| expected.contains(path))
                && expected.iter().all(|path| outputs.contains(path))
        });
    }
    let [
        ShellItem::Pipeline {
            cmds,
            short_circuit: None,
            ..
        },
    ] = items.as_slice()
    else {
        return false;
    };
    let [cmd] = cmds.as_slice() else {
        return false;
    };
    if !cmd.assignments.is_empty() || !cmd.redirs.is_empty() {
        return false;
    }
    let Some(words) = cmd
        .words
        .iter()
        .map(parse::command_name_text)
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    let words = words.iter().map(String::as_str).collect::<Vec<_>>();
    let Some(name) = lookup_spelled_name(shell, builder, env, &words) else {
        return false;
    };
    super::simple_command::captured_literal_text(value).is_some_and(|text| {
        text.starts_with('/')
            && text
                .rsplit_once('/')
                .is_some_and(|(_, program)| program == name)
    })
}

/// An OR list of literal PATH queries can print the first program found,
/// an explicitly spelled fallback for one of those programs, or nothing.
pub(super) fn path_lookup_chain(
    shell: &Shell<'_>,
    builder: &mut PlanBuilder,
    env: &ShellEnv,
    mut tokens: &[Tok],
    items: &[ShellItem],
) -> Option<ResourceExpr> {
    if !(2..=shell.nest.limits.value_limits().max_cardinality).contains(&items.len())
        || env.unread_source
    {
        return None;
    }
    let mut queries = Vec::new();
    let mut fallback = String::new();
    let token_start = |token: &Tok| match token {
        Tok::Word(word) => word.span.start,
        Tok::Op(_, span) | Tok::Redir { span, .. } => span.start,
    };
    let is_newline = |token: &Tok| matches!(token, Tok::Op(Op::Newline, _));
    for (index, item) in items.iter().enumerate() {
        let ShellItem::Pipeline {
            cmds,
            conditional,
            short_circuit,
        } = item
        else {
            return None;
        };
        if (index == 0 && (*conditional || short_circuit.is_some()))
            || (index != 0 && !matches!(short_circuit, Some((_, false))))
        {
            return None;
        }
        let [cmd] = cmds.as_slice() else {
            return None;
        };
        let head = cmd.words.first()?;
        // The parser drops prefixes such as `!`, which change OR selection.
        // Check the lexer tokens between commands, where comments and line
        // continuations have already been handled.
        let (preceding, rest) =
            tokens.split_at(tokens.partition_point(|token| token_start(token) < head.span.start));
        let separators = match (index, preceding) {
            (0, tokens) => tokens,
            (_, [Tok::Op(Op::OrIf, _), rest @ ..]) => rest,
            _ => return None,
        };
        if !separators.iter().all(is_newline)
            || !cmd.assignments.is_empty()
            || !cmd.redirs.iter().all(|redir| {
                redir.kind == RedirKind::Out
                    && redir.fd == Some(2)
                    && redir.named_fd.is_none()
                    && !redir.both
                    && redir
                        .target
                        .as_ref()
                        .and_then(parse::command_name_text)
                        .as_deref()
                        == Some("/dev/null")
            })
        {
            return None;
        }
        tokens = &rest[rest.partition_point(|token| token_start(token) < cmd.span.end)..];
        let words = cmd
            .words
            .iter()
            .map(parse::command_name_text)
            .collect::<Option<Vec<_>>>()?;
        let args = words.iter().map(String::as_str).collect::<Vec<_>>();
        // Zsh's `which` builtin can print its failure to stdout. A later
        // branch would append to that text rather than replace it.
        if args[0] == "which" && builder.script_interpreter() == ScriptInterpreter::Program("zsh") {
            return None;
        }
        if let Some(name) = lookup_spelled_name(shell, builder, env, &args) {
            queries.push((name.to_owned(), !cmd.redirs.is_empty()));
            continue;
        }
        if index + 1 != items.len()
            || queries.is_empty()
            || !cmd.redirs.is_empty()
            || !external_program(env, args[0])
        {
            return None;
        }
        match args.as_slice() {
            ["true"] => {}
            ["echo", path]
                if !path.is_empty()
                    && !path.starts_with('-')
                    && !path.chars().any(char::is_whitespace)
                    && !path.contains(['\\', '~', '*', '?', '[', '{']) =>
            {
                fallback = (*path).to_owned();
            }
            _ => return None,
        }
    }
    let trailing = match tokens {
        [Tok::Op(Op::Semi, _), rest @ ..] => rest,
        tokens => tokens,
    };
    if queries.is_empty() || !trailing.iter().all(is_newline) {
        return None;
    }

    let mut alternatives = Vec::new();
    let mut can_reach_fallback = true;
    for (name, redirected) in queries {
        match shell.search_command_path(builder, env, &name)? {
            ResourceExpr::Literal { value } if value.is_empty() => continue,
            ResourceExpr::Literal { value } => alternatives.push(ResourceExpr::Literal { value }),
            ResourceExpr::Union {
                alternatives: paths,
            } if paths
                .iter()
                .all(|path| matches!(path, ResourceExpr::Literal { .. })) =>
            {
                alternatives.extend(paths);
            }
            _ => return None,
        }
        if !redirected {
            can_reach_fallback = false;
            break;
        }
    }
    if can_reach_fallback {
        alternatives.push(ResourceExpr::Literal { value: fallback });
    }
    if alternatives.len() == 1 {
        return alternatives.pop();
    }
    Some(ResourceExpr::Union { alternatives })
}

fn lookup_output_paths(word: &Word) -> Option<Vec<String>> {
    match word.parts.as_slice() {
        [WordPart::Union(words)] => {
            let mut paths = Vec::new();
            for word in words {
                paths.extend(lookup_output_paths(word)?);
            }
            Some(paths)
        }
        [WordPart::Value(ResourceExpr::Union { alternatives })] => alternatives
            .iter()
            .map(|path| match path {
                ResourceExpr::Literal { value } => Some(value.clone()),
                _ => None,
            })
            .collect(),
        _ => captured_literal(word).map(|path| vec![path]),
    }
}

fn lookup_spelled_name<'a>(
    shell: &Shell<'_>,
    builder: &mut PlanBuilder,
    env: &ShellEnv,
    words: &[&'a str],
) -> Option<&'a str> {
    if env.unread_source
        || words
            .first()
            .is_none_or(|head| !external_program(env, head))
    {
        return None;
    }
    let name = match words {
        ["command", "-v", name]
        | ["command", "-v", "--", name]
        | ["type", "-P", name]
        | ["type", "-P", "--", name]
        | ["which", name]
        | ["env", "which", name] => *name,
        _ => return None,
    };
    if name.is_empty()
        || name.starts_with('-')
        || name.contains(['/', '\\', '~', '*', '?', '[', '{'])
        || env.hashed.contains_key(name)
        || env.hash_alternatives.contains_key(name)
    {
        return None;
    }
    let shell_lookup = || {
        !crate::shell::shell_builtin(name)
            && !matches!(
                name,
                "if" | "then"
                    | "else"
                    | "elif"
                    | "fi"
                    | "case"
                    | "esac"
                    | "for"
                    | "select"
                    | "while"
                    | "until"
                    | "do"
                    | "done"
                    | "in"
                    | "time"
                    | "function"
                    | "coproc"
                    | "!"
                    | "{"
                    | "}"
                    | "[["
                    | "]]"
            )
            && external_program(env, name)
    };
    let proven = match words[0] {
        "command" => shell_lookup(),
        "type" => matches!(
            builder.script_interpreter(),
            ScriptInterpreter::Root | ScriptInterpreter::Program("bash")
        ),
        "which" if builder.script_interpreter() == ScriptInterpreter::Program("zsh") => {
            shell_lookup()
        }
        "which" => shell_lookup() && system_lookup_program(shell, builder, env, "which"),
        "env" => {
            system_lookup_program(shell, builder, env, "env")
                && system_lookup_program(shell, builder, env, "which")
        }
        _ => false,
    };
    proven.then_some(name)
}

/// An external lookup must itself resolve to the system utility. A program
/// earlier in PATH can print unrelated text even when NAME has a known path.
fn system_lookup_program(
    shell: &Shell<'_>,
    builder: &mut PlanBuilder,
    env: &ShellEnv,
    tool: &str,
) -> bool {
    use effinterp_proto::{Fact, ObservationOutcome};
    if env.unexported.contains("PATH")
        || env.hashed.contains_key(tool)
        || env.hash_alternatives.contains_key(tool)
    {
        return false;
    }
    let Some(ResourceExpr::Literal { value: path }) = shell.command_on_path(builder, env, tool)
    else {
        return false;
    };
    let is_system_utility = |path: &str| {
        path.rsplit_once('/').is_some_and(|(dir, name)| {
            matches!(dir, "/bin" | "/usr/bin")
                && (name == tool || (tool == "which" && name == "which.debianutils"))
        })
    };
    is_system_utility(&path)
        && matches!(builder.budget().observe_path(&path), ObservationOutcome::Path(fact)
            if matches!(fact.followed, Fact::Known(ref target) if is_system_utility(&target.path)))
}

/// Quote removal keeps a literal argument's text. An expansion or an
/// unquoted glob, brace or tilde can supply an option whose spelling is unknown.
fn decodes_stored_bytes(program: &str, arguments: &[WordTok]) -> bool {
    // Each word's text after quote removal, `None` where it is unknown.
    let arguments = arguments
        .iter()
        .map(|word| crate::shell::fixed_literal_word_text(word, WordExpansions::COMMAND_WORD));
    crate::program_roles::decoder::decodes(program, arguments)
}

/// The program a substitution runs when it is one external program the
/// engine has no model of, as a make function spelled as shell text is
/// (`$(call f,x)`, `$(addprefix d/,a b)`) or a build tool's query
/// (`$("xcrun" --find clang)`, `$(LC_ALL=C /usr/bin/xcrun --find clang)`).
/// What it prints is that program's own output, which the request neither
/// spells nor conceals, so a program name it prints is unresolved, not
/// hidden. A name a builtin, function, alias, hash binding or
/// `command_not_found_handle` may answer, unread sourced code that may define
/// one, text the request supplies on its stdin (a here-string or
/// here-document), a PATH assignment, a relative path, a program this plan
/// may have put where the name finds it, and decoder modes all leave it a
/// computation the request controls.
pub(super) fn unmodeled_printer(
    shell: &Shell<'_>,
    builder: &PlanBuilder,
    env: &ShellEnv,
    source: &str,
) -> Option<String> {
    let lexed = lex::lex(source);
    if lexed.error.is_some()
        || env.unread_source
        || env.functions.contains_key(super::COMMAND_NOT_FOUND_HANDLE)
        || env
            .function_alternatives
            .contains_key(super::COMMAND_NOT_FOUND_HANDLE)
    {
        return None;
    }
    let items = parse::parse_shell_items(&lexed.toks, source.len() as u32);
    let [
        ShellItem::Pipeline {
            cmds,
            short_circuit: None,
            ..
        },
    ] = items.as_slice()
    else {
        return None;
    };
    let [cmd] = cmds.as_slice() else {
        return None;
    };
    // `command NAME` runs NAME's builtin or PATH program, as a bare NAME does
    // once no function or alias answers it.
    let words = match cmd.words.as_slice() {
        [command, rest @ ..]
            if parse::command_name_text(command).as_deref() == Some("command")
                && external_program(env, "command") =>
        {
            match rest {
                [separator, rest @ ..]
                    if parse::command_name_text(separator).as_deref() == Some("--") =>
                {
                    rest
                }
                rest => rest,
            }
        }
        words => words,
    };
    let name = words.first().and_then(parse::command_name_text)?;
    let program = name.rsplit('/').next().unwrap_or(&name);
    // Before any file mutation no program this plan put anywhere can answer
    // the name, whatever PATH is.
    let placed = || {
        if builder.source_write_count() == 0 {
            return false;
        }
        if name.contains('/') {
            return shell.plan_may_place_program(builder, &name);
        }
        shell.known_path(env).is_none_or(|path| {
            path.split(':').any(|directory| {
                !directory.starts_with('/')
                    || shell.plan_may_place_program(
                        builder,
                        &format!("{}/{name}", directory.trim_end_matches('/')),
                    )
            })
        })
    };
    let input_unsupplied = cmd.redirs.iter().all(|redir| match redir.kind {
        RedirKind::Out | RedirKind::Append => true,
        RedirKind::Dup => redir.fd.is_some_and(|fd| fd != 0),
        RedirKind::In => redir
            .target
            .as_ref()
            .and_then(parse::command_name_text)
            .is_some(),
        _ => false,
    });
    // A model can own one argv form of a program while other literal forms
    // still read as external printers, such as a toolchain's locator query.
    let unmodeled = || {
        shell.nest.catalog.find(program).is_none_or(|model| {
            words
                .iter()
                .map(|word| parse::command_name_text(word).map(Word::literal))
                .collect::<Option<Vec<_>>>()
                .is_some_and(|argv| !model.accepts_argv(&argv))
        })
    };
    (cmd.assignments.iter().all(|assign| assign.name != "PATH")
        && input_unsupplied
        && (!name.contains('/') || name.starts_with('/'))
        && !program.is_empty()
        && !name.starts_with('-')
        && !name.contains(['\\', '~', '*', '?', '[', '{'])
        && !crate::shell::shell_builtin(program)
        && external_program(env, &name)
        && !env.hashed.contains_key(&name)
        && !env.hash_alternatives.contains_key(&name)
        && !env.uncertain_bindings.contains(&name)
        && unmodeled()
        && !decodes_stored_bytes(program, &words[1..])
        && !placed())
    .then_some(name)
}

/// Whether a command substitution used as a program name hides that name
/// behind a transformation. The only transparent producers pass a
/// source-visible literal through unchanged: `echo`/`printf` with literal
/// argument words, or `cat` of a here-string or heredoc literal. A file read
/// (`cat FILE`, `cat < FILE`), a nested substitution, a multi-stage pipeline,
/// `rev`, `tr`, `which`, `command -v`, or any other producer conceals the name.
/// An unparseable or unrecognized producer is treated as hiding. `head_quoted`
/// is the quoting of the substitution where it is consumed: under a quoted head
/// finite brace expansion in `echo`/`printf` stays one source-visible word and
/// a here-string undergoes neither brace nor pathname expansion, while an
/// unquoted head still applies pathname expansion to its output. A tilde prefix
/// only inserts `$HOME` (which Nah resolves concretely) and does not conceal
/// the program name.
pub(super) fn substitution_hides_name(source: &str, head_quoted: bool) -> bool {
    let lexed = lex::lex(source);
    if lexed.error.is_some() {
        return true;
    }
    let items = parse::parse_shell_items(&lexed.toks, source.len() as u32);
    // A transparent producer is one single-stage pipeline, so a `|` between
    // stages or a `&&`/`||` between commands already conceals the name.
    let [
        ShellItem::Pipeline {
            cmds,
            short_circuit: None,
            ..
        },
    ] = items.as_slice()
    else {
        return true;
    };
    let [cmd] = cmds.as_slice() else {
        return true;
    };
    let Some(name) = cmd.words.first().and_then(parse::unquoted_literal_text) else {
        return true;
    };
    let transparent = match name.as_str() {
        // Only literal argument words are visible; a nested `$(...)` or a
        // parameter expansion in an argument hides what is printed. Under a
        // quoted head (`"$(printf '%s' {l,s})"`), finite brace expansion in
        // the producer still produces one source-visible word, while pathname
        // expansion still depends on the filesystem. Tilde expansion is not
        // concealment (`~/bin/tool` resolves through `$HOME`).
        "echo" | "printf" => {
            let expansions = WordExpansions::PATHNAME_ONLY.with_brace(!head_quoted);
            cmd.words[1..]
                .iter()
                .all(|word| crate::shell::is_fixed_literal_word(word, expansions))
        }
        // A here-string or heredoc body is source text; a file operand or an
        // input redirection reads bytes the source never shows. A here-string
        // itself gets no brace or pathname expansion, while an unquoted
        // consuming head still applies pathname expansion to its output.
        "cat" => {
            let here_string_expansions = if head_quoted {
                WordExpansions::NONE
            } else {
                WordExpansions::PATHNAME_ONLY
            };
            cmd.words.len() == 1
                && !cmd.redirs.is_empty()
                && cmd.redirs.iter().all(|redir| match redir.kind {
                    RedirKind::HereString => redir.target.as_ref().is_some_and(|target| {
                        crate::shell::is_fixed_literal_word(target, here_string_expansions)
                    }),
                    // A heredoc body is source-visible only when it cannot
                    // expand: a quoted delimiter, or a body whose `$`/backtick
                    // are all backslash-escaped. `cat <<EOF\n$(which rm)\nEOF`
                    // conceals the name; an escaped `\$(which rm)` is literal.
                    RedirKind::HereDoc => redir
                        .heredoc
                        .as_ref()
                        .is_some_and(|heredoc| !heredoc_body_expands(heredoc)),
                    _ => false,
                })
        }
        _ => false,
    };
    !transparent
}
