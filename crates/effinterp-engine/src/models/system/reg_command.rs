//! Windows `reg.exe`: the registry edits of `reg add`, `reg delete`,
//! `reg copy` and `reg import`, and the files `reg export` and `reg save`
//! write. `reg query` and `reg compare` only read, and `/?` as a switch
//! prints help, so neither changes anything.

use effinterp_proto::{
    AttrValue, BoundaryClass, BoundaryReason, ProvenanceKind, ProvenanceRef, ResourceExpr,
};

use crate::SourcePurpose;
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::common::{
    Attrs, arg_node, boundary, opaque_source_with_provenance, operand_effect,
    unrecognized_arguments_boundary,
};
use crate::nest::SourceResolution;
use crate::value::unresolved_resource;

use super::registry_keys::{
    REGISTRY_DELETE, REGISTRY_WRITE, registry_effect, registry_key, registry_key_resource,
};
use super::system_unmodeled_subcommand;

/// One `reg` operation's switches: those that take the next word as their
/// value, and those that stand alone. `reg` matches them in any letter case.
struct RegSwitches {
    valued: &'static [&'static str],
    flags: &'static [&'static str],
    /// How many operands the operation takes.
    operands: usize,
}

const VIEW_FLAGS: [&str; 2] = ["/reg:32", "/reg:64"];

fn reg_switches(operation: &str) -> Option<RegSwitches> {
    Some(match operation {
        "add" => RegSwitches {
            valued: &["/v", "/t", "/s", "/d"],
            flags: &["/ve", "/f", "/reg:32", "/reg:64"],
            operands: 1,
        },
        "delete" => RegSwitches {
            valued: &["/v"],
            flags: &["/ve", "/va", "/f", "/reg:32", "/reg:64"],
            operands: 1,
        },
        "copy" => RegSwitches {
            valued: &[],
            flags: &["/s", "/f", "/reg:32", "/reg:64"],
            operands: 2,
        },
        "import" => RegSwitches {
            valued: &[],
            flags: &VIEW_FLAGS,
            operands: 1,
        },
        "export" | "save" => RegSwitches {
            valued: &[],
            flags: &["/y", "/reg:32", "/reg:64"],
            operands: 2,
        },
        _ => return None,
    })
}

/// What one invocation bound: its operand words, its switches by their
/// lower-case name with the value word index of a valued one, and the
/// arguments `reg` would not accept.
#[derive(Default)]
struct RegArguments {
    operands: Vec<usize>,
    switches: Vec<(String, Option<usize>)>,
    unknown: Vec<(u32, String)>,
}

impl RegArguments {
    fn has(&self, name: &str) -> bool {
        self.switches.iter().any(|(bound, _)| bound == name)
    }

    fn value<'a>(&self, ctx: &'a InvocationCtx, name: &str) -> Option<Option<&'a str>> {
        self.switches
            .iter()
            .find(|(bound, _)| bound == name)
            .map(|(_, index)| index.and_then(|index| ctx.argv[index].as_literal()))
    }

    fn operand<'a>(&self, ctx: &'a InvocationCtx, position: usize) -> Option<&'a str> {
        self.operands
            .get(position)
            .and_then(|&index| ctx.argv[index].as_literal())
    }
}

fn read_reg_arguments(ctx: &InvocationCtx, switches: &RegSwitches) -> RegArguments {
    let mut bound = RegArguments::default();
    let mut index = 2;
    while index < ctx.argv.len() {
        let word = &ctx.argv[index];
        match word.as_literal() {
            Some(text) if text.starts_with('/') => {
                let name = text.to_ascii_lowercase();
                if switches.valued.contains(&name.as_str()) {
                    let value = (index + 1 < ctx.argv.len()).then_some(index + 1);
                    match value {
                        None => bound.unknown.push((index as u32, text.to_string())),
                        // A value this model cannot read leaves the request
                        // short of exact.
                        Some(at) if ctx.argv[at].as_literal().is_none() => {
                            bound.unknown.push((at as u32, "<dynamic>".into()));
                        }
                        Some(_) => {}
                    }
                    bound.switches.push((name, value));
                    index += 1;
                } else if name == "/?" || switches.flags.contains(&name.as_str()) {
                    bound.switches.push((name, None));
                } else {
                    bound.unknown.push((index as u32, text.to_string()));
                }
            }
            // A word whose text is unknown may be a switch or an operand.
            None => bound.unknown.push((index as u32, "<dynamic>".into())),
            Some(_) if bound.operands.len() < switches.operands => bound.operands.push(index),
            Some(text) => bound.unknown.push((index as u32, text.to_string())),
        }
        index += 1;
    }
    bound
}

/// Model one `reg` invocation.
pub(super) fn model_reg(builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
    if ctx.argv.len() < 2 || ctx.argv[1].as_literal() == Some("/?") {
        return; // Usage or help text only.
    }
    let Some(operation) = ctx.argv[1].as_literal().map(str::to_ascii_lowercase) else {
        system_unmodeled_subcommand(builder, node);
        return;
    };
    if matches!(operation.as_str(), "query" | "compare") {
        return;
    }
    let Some(switches) = reg_switches(&operation) else {
        // restore, load, unload and flags change hives and key flags this
        // model does not state, unless the call only asks for their help.
        if !ctx.argv[2..]
            .iter()
            .any(|word| word.as_literal() == Some("/?"))
        {
            system_unmodeled_subcommand(builder, node);
        }
        return;
    };
    let bound = read_reg_arguments(ctx, &switches);
    // `/?` prints help only where it is a switch; as the value of `/v` or
    // `/d` it is data, and the edit still runs.
    if bound.has("/?") {
        return;
    }
    let exact = bound.unknown.is_empty() && bound.operands.len() == switches.operands;
    if !bound.unknown.is_empty() {
        builder.argument_rejection(node, "reg may reject these arguments");
        unrecognized_arguments_boundary(builder, node, &["filesystem", "system"], &bound.unknown);
    }
    let mut attributes = Attrs::new();
    // /reg:32 reaches the 32-bit view, where HKLM\Software lands under
    // Software\WOW6432Node; the key keeps the spelling the call used.
    if let Some(view) = VIEW_FLAGS.iter().find(|flag| bound.has(flag)) {
        attributes.insert(
            "registry_view".into(),
            AttrValue::String(view.trim_start_matches("/reg:").into()),
        );
    }
    let key_provenance =
        |builder: &mut PlanBuilder, position: usize| match bound.operands.get(position) {
            Some(&index) => vec![node, arg_node(builder, ctx, index as u32)],
            None => vec![node],
        };
    match operation.as_str() {
        "add" | "delete" => {
            let value = if bound.has("/ve") {
                Some(Some(""))
            } else {
                bound.value(ctx, "/v")
            };
            let names_values = value.is_some() || bound.has("/va");
            // A value name this model cannot read leaves the effect on some
            // value of the key it does not name.
            let value = value.flatten();
            if operation == "delete" && names_values {
                // /v, /ve and /va delete values; only a bare delete takes the
                // key with every key below it.
                attributes.insert("values_only".into(), AttrValue::Bool(true));
            } else if operation == "add" && !names_values {
                // A bare add creates the key and writes no value.
                attributes.insert("creates_key".into(), AttrValue::Bool(true));
            }
            let resource = reg_key_resource(builder, node, bound.operand(ctx, 0), value);
            let provenance = key_provenance(builder, 0);
            let effect = if operation == "add" {
                REGISTRY_WRITE
            } else {
                REGISTRY_DELETE
            };
            registry_effect(builder, effect, resource, attributes, exact, provenance);
        }
        "copy" => {
            // The copy sets the destination key's values from the source
            // key's, and /s its subkeys too.
            if bound.has("/s") {
                attributes.insert("recursive".into(), AttrValue::Bool(true));
            }
            let resource = reg_key_resource(builder, node, bound.operand(ctx, 1), None);
            let provenance = key_provenance(builder, 1);
            registry_effect(
                builder,
                REGISTRY_WRITE,
                resource,
                attributes,
                exact,
                provenance,
            );
        }
        "import" => match bound.operands.first() {
            Some(&index) => import_registry_file(builder, ctx, node, index, attributes, exact),
            None => {
                registry_effect(
                    builder,
                    REGISTRY_WRITE,
                    unresolved_resource("reg"),
                    attributes,
                    false,
                    vec![node],
                );
            }
        },
        // export and save write the key's contents to a file.
        _ => {
            if let Some(&index) = bound.operands.get(1) {
                operand_effect(
                    builder,
                    ctx,
                    node,
                    index as u32,
                    &ctx.argv[index],
                    "filesystem.write",
                    Attrs::new(),
                );
            }
        }
    }
}

/// The registry resource a key operand names, raising the boundary that says
/// why where it names no local key: a remote `\\Machine\` key, an unknown
/// root, a malformed path or a word whose text is unknown.
fn reg_key_resource(
    builder: &mut PlanBuilder,
    node: ProvenanceRef,
    operand: Option<&str>,
    value: Option<&str>,
) -> ResourceExpr {
    let resource = registry_key_resource(operand, value);
    if matches!(resource, ResourceExpr::Unresolved { .. }) {
        boundary(
            builder,
            node,
            BoundaryReason::MODEL_COVERAGE,
            BoundaryClass::Unmodeled,
            &["system"],
            "reg key is not a known key of this machine",
        );
    }
    resource
}

/// `reg import FILE` reads a `.reg` file and applies each key and value it
/// lists. Where the file's text is unavailable, or holds lines outside the
/// `.reg` grammar, the import also writes registry keys it does not name.
fn import_registry_file(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
    index: usize,
    attributes: Attrs,
    exact: bool,
) {
    operand_effect(
        builder,
        ctx,
        node,
        index as u32,
        &ctx.argv[index],
        "filesystem.read",
        Attrs::new(),
    );
    let arg = arg_node(builder, ctx, index as u32);
    let unknown_writes = |builder: &mut PlanBuilder, detail: &str| {
        opaque_source_with_provenance(builder, &[node, arg], &["system"], detail);
        registry_effect(
            builder,
            REGISTRY_WRITE,
            unresolved_resource("reg"),
            attributes.clone(),
            false,
            vec![node, arg],
        );
    };
    let resolved = ctx
        .script_operand_path(&ctx.argv[index])
        .map_or(SourceResolution::Unavailable, |path| {
            ctx.resolve_source_operand(builder, &path, SourcePurpose::InvocationInput)
        });
    let (origin, source) = match resolved {
        SourceResolution::Source { origin, source } => (origin, source),
        SourceResolution::Refused(refusal) => {
            if let Some(detail) = crate::models::source_refusal_detail(
                builder,
                refusal,
                "registry file is unavailable",
            ) {
                unknown_writes(builder, &detail);
            }
            return;
        }
        // Source admission decodes UTF-8 and BOM-marked UTF-16, the forms
        // regedit writes; any other encoding is not read.
        SourceResolution::UnsupportedEncoding => {
            unknown_writes(
                builder,
                "registry file is neither UTF-8 nor BOM-marked UTF-16",
            );
            return;
        }
        SourceResolution::AlreadySelected | SourceResolution::Unavailable => {
            unknown_writes(builder, "registry file is unavailable");
            return;
        }
    };
    let input = builder.node(
        ProvenanceKind::SourceInput {
            path: origin,
            digest: effinterp_proto::content_digest(source.as_bytes()),
        },
        &[node],
    );
    let (entries, complete) = registry_file_entries(&source);
    for entry in entries {
        let mut attributes = attributes.clone();
        let (operation, resource) = match entry {
            RegistryFileEntry::Key { key, delete } => {
                if delete {
                    (REGISTRY_DELETE, registry_key_resource(Some(key), None))
                } else {
                    // Naming a key creates it; its values follow as entries.
                    attributes.insert("creates_key".into(), AttrValue::Bool(true));
                    (REGISTRY_WRITE, registry_key_resource(Some(key), None))
                }
            }
            RegistryFileEntry::Value { key, name, delete } => (
                if delete {
                    REGISTRY_DELETE
                } else {
                    REGISTRY_WRITE
                },
                registry_key_resource(Some(key), Some(&name)),
            ),
        };
        registry_effect(
            builder,
            operation,
            resource,
            attributes,
            exact,
            vec![node, arg, input],
        );
    }
    if !complete {
        unknown_writes(
            builder,
            "one or more registry file lines are outside the modeled grammar",
        );
    }
}

/// One key or value a `.reg` file applies.
#[derive(Debug, PartialEq, Eq)]
enum RegistryFileEntry<'a> {
    /// `[KEY]` creates the key, `[-KEY]` deletes it with every key below it.
    Key { key: &'a str, delete: bool },
    /// `"NAME"=DATA` (`@=DATA` for the default value) sets a value of the
    /// key the last header named; `"NAME"=-` deletes it.
    Value {
        key: &'a str,
        name: String,
        delete: bool,
    },
}

/// The entries of a `.reg` file in order, and whether every line was read.
/// The grammar is regedit's: a version line, `;` comments, key headers and
/// value lines, whose data may continue on lines after a trailing `\`. A
/// header whose key names no local key, or a value before any header,
/// leaves the file incomplete.
fn registry_file_entries(source: &str) -> (Vec<RegistryFileEntry<'_>>, bool) {
    let mut entries = Vec::new();
    let mut complete = true;
    let mut key = None;
    let mut continued = false;
    for (number, line) in source.trim_start_matches('\u{feff}').lines().enumerate() {
        let line = line.trim();
        // Only hex data continues onto the next line, and a continuation
        // line holds only more hex bytes. Any other line after a trailing
        // `\` is read as itself, and the cut-off data leaves the file
        // incomplete.
        if std::mem::take(&mut continued) {
            if hex_continuation(line) {
                continued = line.ends_with('\\');
                continue;
            }
            complete = false;
        }
        if line.is_empty()
            || line.starts_with(';')
            || number == 0 && (line == "Windows Registry Editor Version 5.00" || line == "REGEDIT4")
        {
            continue;
        }
        if let Some(header) = line
            .strip_prefix('[')
            .and_then(|line| line.strip_suffix(']'))
        {
            let (delete, header) = match header.strip_prefix('-') {
                Some(header) => (true, header),
                None => (false, header),
            };
            if registry_key(header).is_none() {
                complete = false;
                key = None;
                continue;
            }
            key = (!delete).then_some(header);
            entries.push(RegistryFileEntry::Key {
                key: header,
                delete,
            });
            continue;
        }
        match (key, registry_file_value(line)) {
            (Some(key), Some((name, data))) => {
                let data = data.trim();
                continued = data.starts_with("hex") && data.ends_with('\\');
                entries.push(RegistryFileEntry::Value {
                    key,
                    name,
                    delete: data == "-",
                });
            }
            _ => complete = false,
        }
    }
    (entries, complete)
}

/// Whether a line continues hex data: byte pairs, commas and a final `\`.
fn hex_continuation(line: &str) -> bool {
    !line.is_empty()
        && line.chars().all(|character| {
            character.is_ascii_hexdigit() || matches!(character, ',' | '\\' | ' ' | '\t')
        })
}

/// A value line's name, with `\\` and `\"` unescaped (`""` for `@`), and the
/// data after its `=`.
fn registry_file_value(line: &str) -> Option<(String, &str)> {
    if let Some(data) = line.strip_prefix('@') {
        return Some((String::new(), data.trim_start().strip_prefix('=')?));
    }
    let mut name = String::new();
    let mut characters = line.strip_prefix('"')?.char_indices();
    while let Some((at, character)) = characters.next() {
        match character {
            '\\' => name.push(characters.next()?.1),
            '"' => {
                let rest = line[1 + at + 1..].trim_start().strip_prefix('=')?;
                return Some((name, rest));
            }
            _ => name.push(character),
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_files_list_keys_values_and_deletes_and_flag_unread_lines() {
        let source = "\u{feff}Windows Registry Editor Version 5.00\r\n\r\n\
            ; planted\r\n\
            [HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run]\r\n\
            \"Up \\\"dater\\\"\"=\"C:\\\\evil\\\\run.exe\"\r\n\
            \"Blob\"=hex:01,02,\\\r\n  03,04\r\n\
            @=-\r\n\
            [-HKEY_LOCAL_MACHINE\\Software\\Old]\r\n";
        let run = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
        assert_eq!(
            registry_file_entries(source),
            (
                vec![
                    RegistryFileEntry::Key {
                        key: run,
                        delete: false
                    },
                    RegistryFileEntry::Value {
                        key: run,
                        name: "Up \"dater\"".into(),
                        delete: false
                    },
                    RegistryFileEntry::Value {
                        key: run,
                        name: "Blob".into(),
                        delete: false
                    },
                    RegistryFileEntry::Value {
                        key: run,
                        name: String::new(),
                        delete: true
                    },
                    RegistryFileEntry::Key {
                        key: "HKEY_LOCAL_MACHINE\\Software\\Old",
                        delete: true
                    },
                ],
                true
            )
        );
        // Only hex data continues: a comment, string or header ending in `\`
        // does not hide the next header from the import.
        let run = r"[HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run]";
        for hiding_line in [r"; backup path C:\temp\", r#""A"="C:\\"#, r#""A"=hex:01,\"#] {
            let source = format!(
                "[HKEY_CURRENT_USER\\Software\\MyApp]\n{hiding_line}\n{run}\n\"U\"=\"x\"\n"
            );
            let (entries, _) = registry_file_entries(&source);
            assert!(
                entries.iter().any(|entry| matches!(
                    entry,
                    RegistryFileEntry::Value { key, name, .. } if key.ends_with(r"\Run") && name == "U"
                )),
                "{source}"
            );
        }
        for unread in [
            "\"orphan\"=\"x\"",
            "[\\\\server\\HKLM\\Software]",
            "garbage",
        ] {
            assert!(!registry_file_entries(unread).1, "{unread}");
        }
    }
}
