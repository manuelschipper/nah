use std::{borrow::Cow, collections::HashMap};

use effinterp_proto::{ResourceExpr, ResourceIdentity};
use lib_ruby_parser::Node;
use lib_ruby_parser::nodes::Send;

use crate::value::unresolved_resource;

use super::super::syntax::{ruby_literal_string, ruby_literal_string_parts};
use super::decoded_values::{RubyDecodedLocals, ruby_decoded_literal_text, ruby_value_is_decoded};
use super::resource_values::resolve_ruby_resource_value;
use super::{RubyModelScope, RubyModeledSend};

/// An unknown or empty executable name leaves the process resource unresolved.
pub(in crate::lang::ruby) fn ruby_executable_resource(name: Option<&str>) -> ResourceExpr {
    match name {
        Some(n) if !n.is_empty() => ResourceExpr::Concrete {
            identity: ResourceIdentity::Process {
                executable: n.to_string(),
                path: None,
                argv: Vec::new(),
                cwd: None,
            },
        },
        _ => unresolved_resource("process"),
    }
}

/// The executable a literal shell command line names (its first word).
pub(in crate::lang::ruby) fn ruby_shell_executable_resource(cmd: &str) -> ResourceExpr {
    ruby_executable_resource(cmd.split_whitespace().next())
}

/// Positional spawn arguments: trailing option hashes/kwargs and block-passes
/// do not name the command.
fn spawn_args(args: &[Node]) -> Vec<&Node> {
    args.iter()
        .filter(|a| !matches!(a, Node::Hash(_) | Node::Kwargs(_) | Node::BlockPass(_)))
        .collect()
}

/// The value of a spawn option (`chdir:`, `out:`) in the trailing options hash.
fn spawn_option<'a>(args: &'a [Node], name: &str) -> Option<&'a Node> {
    let pairs = args.iter().rev().find_map(|argument| match argument {
        Node::Kwargs(kwargs) => Some(&kwargs.pairs),
        Node::Hash(hash) => Some(&hash.pairs),
        _ => None,
    })?;
    for pair in pairs {
        let Node::Pair(pair) = pair else {
            continue;
        };
        let key = match &*pair.key {
            Node::Sym(sym) => sym.name.to_string_lossy(),
            Node::Str(st) => st.value.to_string_lossy(),
            _ => continue,
        };
        if key == name {
            return Some(&pair.value);
        }
    }
    None
}

fn spawn_word(node: &Node, env: &HashMap<String, ResourceExpr>, cwd: Option<&str>) -> ResourceExpr {
    if let Some(value) = ruby_literal_string(node) {
        return ResourceExpr::Literal { value };
    }
    match resolve_ruby_resource_value(node, env, cwd) {
        ResourceExpr::Parameter { name } => ResourceExpr::Parameter { name },
        ResourceExpr::Literal { value } => ResourceExpr::Literal { value },
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => ResourceExpr::Literal { value: path },
        other => other,
    }
}

/// Only IO.popen accepts an I/O mode after a command string. Command options retain their caller bindings.
pub(super) fn model_ruby_spawn(
    args: &[Node],
    scope: &RubyModelScope,
    accepts_io_mode: bool,
) -> RubyModeledSend {
    let (env, cwd) = (scope.env, scope.cwd);
    let chdir =
        spawn_option(args, "chdir").map(|value| resolve_ruby_resource_value(value, env, cwd));
    // Only a path names a file; `out: :err` or an IO object does not.
    let stdout = spawn_option(args, "out")
        .filter(|value| matches!(value, Node::Str(_) | Node::Dstr(_)))
        .map(|value| resolve_ruby_resource_value(value, env, cwd));
    let args = spawn_args(args);
    let Some(first) = args.first() else {
        return RubyModeledSend::None;
    };
    if args.len() == 1 || accepts_io_mode && args.len() == 2 {
        if ruby_value_is_decoded(first, scope.decoded_locals) {
            return RubyModeledSend::DecodedCode("shell command");
        }
        let parts = match first {
            Node::Dstr(string) => Some(&string.parts),
            Node::Heredoc(string) => Some(&string.parts),
            _ => None,
        };
        if let Some(source) = parts.and_then(|parts| {
            decoded_shell_source(parts, scope.decoded_locals, scope.ctx.max_source_bytes)
        }) {
            return match source {
                Some(value) => RubyModeledSend::ShellSpawn {
                    source: ResourceExpr::Literal { value },
                    cwd: chdir,
                    stdout,
                },
                None => RubyModeledSend::DecodedCode("shell command"),
            };
        }
    }
    // Kernel spawn form `system([prog, argv0], args...)`: `prog` runs and
    // `argv0` only renames it.
    if !accepts_io_mode
        && let Node::Array(a) = first
        && a.elements.len() == 2
    {
        let mut argv = vec![spawn_word(&a.elements[0], env, cwd)];
        argv.extend(
            args[1..]
                .iter()
                .map(|argument| spawn_word(argument, env, cwd)),
        );
        return RubyModeledSend::ExecSpawn {
            argv,
            cwd: chdir,
            stdout,
        };
    }
    // Array form: an explicit argv (`IO.popen(['git', '-C', dir, ...])`).
    if let Node::Array(a) = first {
        let argv: Vec<ResourceExpr> = a
            .elements
            .iter()
            .map(|element| spawn_word(element, env, cwd))
            .collect();
        if argv.is_empty() {
            return RubyModeledSend::SpawnUnresolved(None);
        }
        return RubyModeledSend::ExecSpawn {
            argv,
            cwd: chdir,
            stdout,
        };
    }
    // Single argument: a shell command line.
    if args.len() == 1 {
        return match ruby_literal_string(first) {
            Some(cmd) => RubyModeledSend::ShellSpawn {
                source: ResourceExpr::Literal { value: cmd },
                cwd: chdir,
                stdout,
            },
            None => {
                let source = spawn_word(first, env, cwd);
                if matches!(
                    source,
                    ResourceExpr::Parameter { .. } | ResourceExpr::Literal { .. }
                ) {
                    RubyModeledSend::ShellSpawn {
                        source,
                        cwd: chdir,
                        stdout,
                    }
                } else {
                    RubyModeledSend::SpawnUnresolved(leading_literal_word(first))
                }
            }
        };
    }
    let io_mode = accepts_io_mode
        && args.len() == 2
        && ruby_literal_string(args[1]).is_some_and(|mode| {
            let mut chars = mode.chars();
            matches!(chars.next(), Some('r' | 'w' | 'a'))
                && chars.all(|ch| matches!(ch, 'b' | 't' | '+'))
        });
    if let Some(cmd) = ruby_literal_string(first)
        && (io_mode
            || (args.len() == 2
                && ruby_literal_string(args[1]).is_none()
                && cmd.contains(char::is_whitespace)))
    {
        return RubyModeledSend::ShellSpawn {
            source: ResourceExpr::Literal { value: cmd },
            cwd: chdir,
            stdout,
        };
    }
    // Multi-argument form: a direct exec. Partial argv nests with Unknown words
    // instead of dropping the recoverable literals.
    let argv: Vec<ResourceExpr> = args
        .iter()
        .map(|argument| spawn_word(argument, env, cwd))
        .collect();
    RubyModeledSend::ExecSpawn {
        argv,
        cwd: chdir,
        stdout,
    }
}

/// Backtick/%x parts: nest literal commands, including proven decoded operands.
pub(in crate::lang::ruby) fn model_ruby_backticks(
    parts: &[Node],
    decoded_locals: &RubyDecodedLocals,
    max_source_bytes: u64,
) -> RubyModeledSend {
    let literal = match decoded_shell_source(parts, decoded_locals, max_source_bytes) {
        Some(Some(source)) => Some(source),
        Some(None) => return RubyModeledSend::DecodedCode("shell command"),
        None => ruby_literal_string_parts(parts),
    };
    match literal {
        Some(cmd) => RubyModeledSend::ShellSpawn {
            source: ResourceExpr::Literal { value: cmd },
            cwd: None,
            stdout: None,
        },
        None => RubyModeledSend::SpawnUnresolved(
            parts
                .first()
                .and_then(ruby_literal_string)
                .and_then(|s| s.split_whitespace().next().map(str::to_string)),
        ),
    }
}

/// No result means there was no decoder. A decoder with uncertain bytes or
/// position remains a decoded-code launch.
fn decoded_shell_source(
    parts: &[Node],
    locals: &RubyDecodedLocals,
    max_source_bytes: u64,
) -> Option<Option<String>> {
    if !parts.iter().any(|part| {
        matches!(part, Node::Begin(interpolation)
            if interpolation.statements.last().is_some_and(|value| ruby_value_is_decoded(value, locals)))
    }) {
        return None;
    }
    Some((|| {
        let mut source = String::new();
        let mut decoded = Vec::new();
        for part in parts {
            let text = match part {
                Node::Str(text) => Cow::Borrowed(std::str::from_utf8(text.value.as_raw()).ok()?),
                Node::Begin(interpolation) => {
                    let [value] = interpolation.statements.as_slice() else {
                        return None;
                    };
                    match value {
                        Node::Lvar(local) => Cow::Borrowed(locals.get(&local.name)?.as_deref()?),
                        value if ruby_value_is_decoded(value, locals) => {
                            Cow::Owned(ruby_decoded_literal_text(value)?)
                        }
                        _ => return None,
                    }
                }
                _ => return None,
            };
            let start = source.len();
            if text.len() as u64 > max_source_bytes.saturating_sub(start as u64) {
                return None;
            }
            source.push_str(&text);
            if matches!(part, Node::Begin(_)) {
                decoded.push(start..source.len());
            }
        }
        crate::shell::decoded_shell_arguments(&source, &decoded).then_some(source)
    })())
}

/// The first literal word of a partially-literal command string (a Dstr whose
/// head part is a literal), e.g. `"git -C #{dir} status"` -> `git`.
fn leading_literal_word(node: &Node) -> Option<String> {
    let parts = match node {
        Node::Dstr(d) => &d.parts,
        Node::Heredoc(h) => &h.parts,
        _ => return None,
    };
    parts
        .first()
        .and_then(ruby_literal_string)
        .and_then(|s| s.split_whitespace().next().map(str::to_string))
}

/// Open3 pipeline stages stay unresolved when supplied through its pipeline APIs.
pub(super) fn model_ruby_open3(s: &Send, scope: &RubyModelScope) -> RubyModeledSend {
    match s.method_name.as_str() {
        "capture2" | "capture2e" | "capture3" | "popen2" | "popen2e" | "popen3" => {
            model_ruby_spawn(&s.args, scope, false)
        }
        "pipeline" | "pipeline_r" | "pipeline_w" => RubyModeledSend::SpawnUnresolved(None),
        _ => RubyModeledSend::None,
    }
}
