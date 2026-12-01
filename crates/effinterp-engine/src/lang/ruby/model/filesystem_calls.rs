use std::collections::HashMap;

use effinterp_proto::ResourceExpr;
use lib_ruby_parser::Node;
use lib_ruby_parser::nodes::Send;

use crate::resource_transfer::TransferBinding;
use crate::summary::contains_unresolved;

use super::super::receiver_types::{RubyReceiverType, ruby_live_receiver_type};
use super::super::syntax::ruby_literal_string;
use super::decoded_values::ruby_decoded_literal_bytes;
use super::file_permissions::model_ruby_chmod;
use super::resource_values::resolve_ruby_resource_value;
use super::{RubyModelScope, RubyModeledSend, ruby_modeled_effect};

/// File methods distinguish bytes read by the program, metadata probes, and changes to the entry.
pub(super) fn model_ruby_file_call(s: &Send, scope: &RubyModelScope) -> RubyModeledSend {
    match s.method_name.as_str() {
        "truncate" if scope.ctx.literal_builtins => {
            fs_first(&s.args, scope.env, scope.cwd, "filesystem.write")
        }
        "delete" | "unlink" => {
            each_operand(&s.args, scope.env, scope.cwd, "filesystem.delete", false)
        }
        "write" | "binwrite" => file_write(&s.args, scope.env, scope.cwd),
        "read" | "readlines" | "foreach" | "binread" => {
            fs_content_first(&s.args, scope.env, scope.cwd)
        }
        "stat" | "lstat" | "exist?" | "exists?" | "symlink?" | "mtime" | "size" | "readlink"
        | "realpath" => fs_meta_first(&s.args, scope.env, scope.cwd),
        "open" => file_open(&s.args, scope.env, scope.cwd),
        "rename" => file_rename(&s.args, scope.env, scope.cwd),
        "chmod" | "lchmod" => model_ruby_chmod(&s.args, scope.env, scope.cwd, false, false),
        _ => RubyModeledSend::None,
    }
}

/// These IO methods use the first operand as a file path. The caller handles IO.popen.
pub(super) fn model_ruby_io_file_call(s: &Send, scope: &RubyModelScope) -> RubyModeledSend {
    match s.method_name.as_str() {
        "write" => file_write(&s.args, scope.env, scope.cwd),
        "read" | "readlines" | "binread" | "foreach" => {
            fs_content_first(&s.args, scope.env, scope.cwd)
        }
        _ => RubyModeledSend::None,
    }
}

/// FileUtils file transfers carry their possible source reads and writes as paired effects.
pub(super) fn model_ruby_fileutils_call(s: &Send, scope: &RubyModelScope) -> RubyModeledSend {
    match s.method_name.as_str() {
        "rm" | "remove" | "rm_f" | "safe_unlink" => {
            each_operand(&s.args, scope.env, scope.cwd, "filesystem.delete", false)
        }
        "rm_rf" | "rm_r" | "remove_entry_secure" | "remove_dir" => {
            each_operand(&s.args, scope.env, scope.cwd, "filesystem.delete", true)
        }
        "mkdir" | "mkdir_p" | "makedirs" => {
            each_operand(&s.args, scope.env, scope.cwd, "filesystem.create", false)
        }
        "cp" | "copy" | "cp_r" | "copy_file" => file_copy(&s.args, scope.env, scope.cwd),
        "mv" | "move" => file_move(&s.args, scope.env, scope.cwd),
        "touch" => each_operand(&s.args, scope.env, scope.cwd, "filesystem.write", false),
        "chmod" => model_ruby_chmod(&s.args, scope.env, scope.cwd, false, true),
        "chmod_R" => model_ruby_chmod(&s.args, scope.env, scope.cwd, true, true),
        _ => RubyModeledSend::None,
    }
}

/// Directory reads here select entries through the first path operand.
pub(super) fn model_ruby_dir_call(s: &Send, scope: &RubyModelScope) -> RubyModeledSend {
    match s.method_name.as_str() {
        "mkdir" => fs_first(&s.args, scope.env, scope.cwd, "filesystem.create"),
        "delete" | "unlink" | "rmdir" => {
            fs_first(&s.args, scope.env, scope.cwd, "filesystem.delete")
        }
        "entries" | "children" | "each_child" | "foreach" | "glob" => {
            fs_first(&s.args, scope.env, scope.cwd, "filesystem.read")
        }
        _ => RubyModeledSend::None,
    }
}

/// YAML load-file calls record a read of their first operand.
pub(super) fn model_ruby_yaml_file_call(s: &Send, scope: &RubyModelScope) -> RubyModeledSend {
    match s.method_name.as_str() {
        "load_file" | "safe_load_file" | "unsafe_load_file" => {
            fs_first(&s.args, scope.env, scope.cwd, "filesystem.read")
        }
        _ => RubyModeledSend::None,
    }
}

/// The caller must establish the Rake DSL before dispatching bare filesystem helpers.
pub(super) fn model_rake_filesystem_call(
    s: &Send,
    scope: &RubyModelScope,
) -> Option<RubyModeledSend> {
    Some(match s.method_name.as_str() {
        "rm" => each_operand(&s.args, scope.env, scope.cwd, "filesystem.delete", false),
        "rm_rf" | "rm_r" => each_operand(&s.args, scope.env, scope.cwd, "filesystem.delete", true),
        "mkdir" | "mkdir_p" => {
            each_operand(&s.args, scope.env, scope.cwd, "filesystem.create", false)
        }
        "rmdir" => fs_first(&s.args, scope.env, scope.cwd, "filesystem.delete"),
        "cp" | "cp_r" | "install" => file_copy(&s.args, scope.env, scope.cwd),
        "mv" => file_move(&s.args, scope.env, scope.cwd),
        "ln_s" => s.args.get(1).map_or(RubyModeledSend::None, |target| {
            RubyModeledSend::effects(vec![ruby_modeled_effect(
                "filesystem.create",
                resolve_ruby_resource_value(target, scope.env, scope.cwd),
                false,
            )])
        }),
        "touch" => each_operand(&s.args, scope.env, scope.cwd, "filesystem.write", false),
        "chmod" => model_ruby_chmod(&s.args, scope.env, scope.cwd, false, true),
        "chmod_R" => model_ruby_chmod(&s.args, scope.env, scope.cwd, true, true),
        _ => return None,
    })
}

/// Pathname calls need both a proven Pathname receiver and a recoverable resource.
pub(super) fn model_ruby_pathname_call(
    s: &Send,
    scope: &RubyModelScope,
) -> Option<RubyModeledSend> {
    let method = s.method_name.as_str();
    if let Some(receiver) = s.recv.as_deref()
        && matches!(
            method,
            "rmtree" | "unlink" | "delete" | "mkpath" | "write" | "read" | "children" | "glob"
        )
        && matches!(
            ruby_live_receiver_type(
                receiver,
                scope.vars,
                scope.class_refs,
                scope.ivars,
                scope.class,
                scope.ctx,
            ),
            Some(RubyReceiverType::Instance(class)) if class == "Pathname"
        )
    {
        let resource = resolve_ruby_resource_value(receiver, scope.env, scope.cwd);
        if !contains_unresolved(&resource) {
            let (operation, recursive) = match method {
                "rmtree" => ("filesystem.delete", true),
                "unlink" | "delete" => ("filesystem.delete", false),
                "mkpath" => ("filesystem.create", false),
                "write" => ("filesystem.write", false),
                "read" | "children" | "glob" => ("filesystem.read", false),
                _ => unreachable!(),
            };
            let mut effect = ruby_modeled_effect(operation, resource, recursive);
            if method == "read" {
                effect.attributes.insert(
                    "access_purpose".to_string(),
                    effinterp_proto::AttrValue::String("program_input".into()),
                );
            }
            return Some(RubyModeledSend::effects(vec![effect]));
        }
    }
    None
}

fn file_open(
    args: &[Node],
    env: &HashMap<String, ResourceExpr>,
    cwd: Option<&str>,
) -> RubyModeledSend {
    let mode = args
        .get(1)
        .and_then(ruby_literal_string)
        .unwrap_or_default();
    let op = if mode.contains('w') || mode.contains('a') || mode.contains('+') {
        "filesystem.write"
    } else {
        "filesystem.read"
    };
    fs_first(args, env, cwd, op)
}

fn fs_first(
    args: &[Node],
    env: &HashMap<String, ResourceExpr>,
    cwd: Option<&str>,
    op: &str,
) -> RubyModeledSend {
    match args.first() {
        Some(a) => RubyModeledSend::effects(vec![ruby_modeled_effect(
            op,
            resolve_ruby_resource_value(a, env, cwd),
            false,
        )]),
        None => RubyModeledSend::None,
    }
}

fn file_write(
    args: &[Node],
    env: &HashMap<String, ResourceExpr>,
    cwd: Option<&str>,
) -> RubyModeledSend {
    let Some(path) = args.first() else {
        return RubyModeledSend::None;
    };
    let mut write = ruby_modeled_effect(
        "filesystem.write",
        resolve_ruby_resource_value(path, env, cwd),
        false,
    );
    if args.len() == 2 {
        write
            .attributes
            .insert("truncate".into(), effinterp_proto::AttrValue::Bool(true));
    }
    if let Some(Node::Str(data)) = args.get(1) {
        write.attributes.insert(
            "written_content".into(),
            effinterp_proto::AttrValue::String(data.value.to_string_lossy()),
        );
    }
    if let Some(format) = args
        .get(1)
        .and_then(ruby_decoded_literal_bytes)
        .and_then(|bytes| crate::embedded_archive::format(&bytes))
    {
        write.attributes.insert(
            crate::embedded_archive::ATTRIBUTE.into(),
            effinterp_proto::AttrValue::String(format.into()),
        );
    }
    RubyModeledSend::effects(vec![write])
}

fn file_copy(
    args: &[Node],
    env: &HashMap<String, ResourceExpr>,
    cwd: Option<&str>,
) -> RubyModeledSend {
    file_transfer(args, env, cwd, &["filesystem.read"], None)
}

/// `File.rename` is a proven rename: it moves the source directory entry and
/// invents no source content read. `filesystem.move` stays the semantic layer.
fn file_rename(
    args: &[Node],
    env: &HashMap<String, ResourceExpr>,
    cwd: Option<&str>,
) -> RubyModeledSend {
    file_transfer(
        args,
        env,
        cwd,
        &["filesystem.delete"],
        Some("filesystem.move"),
    )
}

/// `FileUtils.mv` is a general move utility: it may rename the entry or copy
/// the content and delete the source, so the possible copy read is published
/// alongside the entry mutation without being required by the move itself.
fn file_move(
    args: &[Node],
    env: &HashMap<String, ResourceExpr>,
    cwd: Option<&str>,
) -> RubyModeledSend {
    file_transfer(
        args,
        env,
        cwd,
        &["filesystem.read", "filesystem.delete"],
        Some("filesystem.move"),
    )
}

/// A source-to-destination transfer between the first two operands, with the
/// source-side interactions the modeled operation proves and the destination
/// entry write. Every source-side interaction pairs with the destination, so
/// reach and diff see the movement without knowing what `filesystem.move`
/// means.
fn file_transfer(
    args: &[Node],
    env: &HashMap<String, ResourceExpr>,
    cwd: Option<&str>,
    source_operations: &[&str],
    layer: Option<&str>,
) -> RubyModeledSend {
    let Some(source) = args.first() else {
        return RubyModeledSend::None;
    };
    let Some(target) = args.get(1) else {
        // Without a destination operand the known source-side effects are
        // still published; only the pairing is unavailable.
        return match layer {
            Some(layer) => RubyModeledSend::effects(vec![ruby_modeled_effect(
                layer,
                resolve_ruby_resource_value(source, env, cwd),
                false,
            )]),
            None => RubyModeledSend::None,
        };
    };
    let source_resource = resolve_ruby_resource_value(source, env, cwd);
    let mut effects = Vec::new();
    if let Some(layer) = layer {
        effects.push(ruby_modeled_effect(layer, source_resource.clone(), false));
    }
    let source_slots = source_operations
        .iter()
        .map(|operation| {
            effects.push(ruby_modeled_effect(
                operation,
                source_resource.clone(),
                false,
            ));
            effects.len() as u32 - 1
        })
        .collect::<Vec<_>>();
    effects.push(ruby_modeled_effect(
        "filesystem.write",
        resolve_ruby_resource_value(target, env, cwd),
        false,
    ));
    let destination = effects.len() as u32 - 1;
    RubyModeledSend::Effects {
        transfers: source_slots
            .into_iter()
            .map(|source| TransferBinding::new(source, destination))
            .collect(),
        effects,
        boundary: None,
    }
}

/// A read that returns the file's bytes to the program, which may print,
/// send or store them.
fn fs_content_first(
    args: &[Node],
    env: &HashMap<String, ResourceExpr>,
    cwd: Option<&str>,
) -> RubyModeledSend {
    match args.first() {
        Some(a) => {
            let mut e = ruby_modeled_effect(
                "filesystem.read",
                resolve_ruby_resource_value(a, env, cwd),
                false,
            );
            e.attributes.insert(
                "access_purpose".to_string(),
                effinterp_proto::AttrValue::String("program_input".into()),
            );
            RubyModeledSend::effects(vec![e])
        }
        None => RubyModeledSend::None,
    }
}

/// Stat-flavored probes (`File.stat`/`exist?`/`readlink`/...) are metadata
/// reads: `filesystem.read` carrying the same `metadata` attribute the
/// fsutils ls/stat command models use.
fn fs_meta_first(
    args: &[Node],
    env: &HashMap<String, ResourceExpr>,
    cwd: Option<&str>,
) -> RubyModeledSend {
    match args.first() {
        Some(a) => {
            let mut e = ruby_modeled_effect(
                "filesystem.read",
                resolve_ruby_resource_value(a, env, cwd),
                false,
            );
            e.attributes.insert(
                "metadata".to_string(),
                effinterp_proto::AttrValue::Bool(true),
            );
            RubyModeledSend::effects(vec![e])
        }
        None => RubyModeledSend::None,
    }
}

fn each_operand(
    args: &[Node],
    env: &HashMap<String, ResourceExpr>,
    cwd: Option<&str>,
    op: &str,
    recursive: bool,
) -> RubyModeledSend {
    let effects = args
        .iter()
        .filter(|a| !matches!(a, Node::Hash(_) | Node::Kwargs(_) | Node::BlockPass(_)))
        .map(|a| ruby_modeled_effect(op, resolve_ruby_resource_value(a, env, cwd), recursive))
        .collect();
    RubyModeledSend::effects(effects)
}
