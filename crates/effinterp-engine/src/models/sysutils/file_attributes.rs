use effinterp_proto::{AttrValue, ProvenanceRef};

use super::exact_metadata_effect;
use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, scan};
use crate::models::common::{
    Attrs, fs_full_no_spawn, operand_effect, unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;

/// Linux file attributes use each command's grammar. `setfacl` applies
/// changes to each file in argument order.
pub(super) struct FileAttributes;

impl CommandModel for FileAttributes {
    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process"]
    }

    fn id(&self) -> &'static str {
        "util/fileattr@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["chattr", "setfacl"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let command = ctx.argv[0]
            .as_literal()
            .and_then(|name| name.rsplit('/').next())
            .unwrap_or("");
        let mut unknown_flags = Vec::new();
        // Each operand with whether the change is recursive and whether it
        // leaves the file's `other` entry granting write.
        let operands: Vec<(u32, &Word, bool, bool)> = if command == "setfacl" {
            // acl's setfacl parses with getopt_long, so an unambiguous long
            // prefix such as `--rec` selects `--recursive`.
            let scanned = scan(
                ctx.argv,
                &FlagSpec {
                    allow_abbreviation: true,
                    value_flags: &[
                        "-m",
                        "--modify",
                        "-x",
                        "--remove",
                        "-s",
                        "--set",
                        "-M",
                        "--modify-file",
                        "-X",
                        "--remove-file",
                        "--set-file",
                        "--restore",
                    ],
                    known_flags: &[
                        "-b",
                        "--remove-all",
                        "-k",
                        "--remove-default",
                        "-n",
                        "--no-mask",
                        "--mask",
                        "-d",
                        "--default",
                        "-R",
                        "--recursive",
                        "-L",
                        "--logical",
                        "-P",
                        "--physical",
                        "-t",
                        "--test",
                        "-v",
                        "--version",
                        "-h",
                        "--help",
                    ],
                },
            );
            let operations = setfacl_operations(&scanned);
            unknown_flags = scanned.unknown_flags;
            operations
        } else {
            let (recursive, files) = chattr_arguments(ctx.argv);
            files
                .into_iter()
                .map(|(index, operand)| (index, operand, recursive, false))
                .collect()
        };
        for (index, operand, recursive, world_write) in operands {
            // An ACL edit is a permission change: the owner, group and other
            // entries are the file's mode bits, and every other entry grants
            // or revokes access the way chmod does (acl(5)).
            let action = if command == "setfacl" {
                "chmod"
            } else {
                command
            };
            let mut attributes: Attrs = [("action".into(), AttrValue::String(action.into()))]
                .into_iter()
                .collect();
            if command == "setfacl" {
                attributes.insert("acl_edit".into(), AttrValue::Bool(true));
            }
            if recursive {
                attributes.insert("recursive".into(), AttrValue::Bool(true));
            }
            if world_write {
                attributes.insert("world_write".into(), AttrValue::Bool(true));
            }
            // setfacl's whole argv was reviewed, so each operand is exactly
            // a file it edits.
            if command == "setfacl" && unknown_flags.is_empty() {
                exact_metadata_effect(builder, ctx, model_node, index, operand, attributes);
            } else {
                operand_effect(
                    builder,
                    ctx,
                    model_node,
                    index,
                    operand,
                    "filesystem.metadata",
                    attributes,
                );
            }
        }
        fs_full_no_spawn(builder);
        unrecognized_arguments_boundary(builder, model_node, &["filesystem"], &unknown_flags);
    }
}

/// The files chattr changes, and whether a valid invocation recurses, parsed
/// the way e2fsprogs' chattr.c `decode_arg` reads its arguments. Words are
/// read in order until `--` or the first word that does not start with `-`,
/// `+` or `=`; every later word is a file. In a `-` word, R, V and f are
/// options, p and v each take the next word as their value, and any other
/// letter is an attribute to remove, so `-Ri` recurses and `-Rv 1` consumes
/// the `1`. `+` and `=` words hold attribute letters only, so `+R` is not
/// recursion. chattr prints usage and changes nothing on an unknown letter, a
/// missing or malformed value, no mode, `=` mixed with `-` or `+`, or a letter
/// both added and removed. A value that is not a literal cannot be checked and
/// is taken as valid.
///
/// Only the returned recursion is certified by that validity check. The files
/// are returned even when chattr would reject the invocation, so callers keep
/// them as conservative targets rather than a validated change set.
fn chattr_arguments(argv: &[Word]) -> (bool, Vec<(u32, &Word)>) {
    const ATTRIBUTES: &str = "ASDacmdeijPsutTCxF";
    let (mut recursive, mut valid, mut value) = (false, true, false);
    let (mut add, mut set) = (false, false);
    let (mut added, mut removed) = (String::new(), String::new());
    let mut index = 1;
    while let Some(text) = argv.get(index).and_then(Word::as_literal) {
        if text == "--" {
            index += 1;
            break;
        }
        let mut letters = text.chars();
        match letters.next() {
            Some('-') => {
                for letter in letters {
                    match letter {
                        'R' => recursive = true,
                        'V' | 'f' => {}
                        'p' | 'v' => {
                            index += 1;
                            value = true;
                            valid &= argv
                                .get(index)
                                .is_some_and(|word| word.as_literal().is_none_or(chattr_number));
                        }
                        _ => {
                            valid &= ATTRIBUTES.contains(letter);
                            removed.push(letter);
                        }
                    }
                }
            }
            Some(mode @ ('+' | '=')) => {
                add |= mode == '+';
                set |= mode == '=';
                let letters = letters.as_str();
                valid &= letters.chars().all(|letter| ATTRIBUTES.contains(letter));
                added.push_str(letters);
            }
            _ => break,
        }
        index += 1;
    }
    let remove = !removed.is_empty();
    valid &= (add || remove || set || value)
        && !(set && (add || remove))
        && !removed.chars().any(|letter| added.contains(letter));
    let files = (index..argv.len())
        .map(|index| (index as u32, &argv[index]))
        .collect();
    (recursive && valid, files)
}

/// Whether chattr accepts `text` as a `-p` or `-v` value: `strtol(text,
/// &end, 0)` must consume all of it. Leading whitespace and a sign are
/// allowed, `0x` selects hex and a leading `0` octal, so `0x1f`, ` -7` and
/// `017` pass while `08`, `1junk`, `1 ` and `--` do not.
fn chattr_number(text: &str) -> bool {
    let rest = text.trim_start_matches([' ', '\t', '\n', '\x0b', '\x0c', '\r']);
    let rest = rest.strip_prefix(['+', '-']).unwrap_or(rest);
    let (digits, radix) = match rest.strip_prefix("0x").or(rest.strip_prefix("0X")) {
        Some(hex) if hex.starts_with(|digit: char| digit.is_ascii_hexdigit()) => (hex, 16),
        _ if rest.starts_with('0') => (rest, 8),
        _ => (rest, 10),
    };
    // strtol converts nothing in an empty string and leaves `end` at its
    // terminator, which chattr accepts.
    text.is_empty() || (!digits.is_empty() && digits.chars().all(|digit| digit.is_digit(radix)))
}

/// The files setfacl changes, in argument order, with the recursion and
/// other-write grant in force for each. setfacl.c reads options and files in
/// the order given: each file receives the ACL changes collected since the
/// last file, and the next option starts a fresh collection. A file with no
/// collected change, `--version` or `--help` ends the run. `-d` makes every later entry a default
/// entry, which only seeds files created later; `-R` and `--test` hold for
/// every later file.
fn setfacl_operations<'a>(
    scanned: &crate::models::args::Scanned<'a>,
) -> Vec<(u32, &'a Word, bool, bool)> {
    enum SetfaclEvent<'s, 'a> {
        Flag(&'s crate::models::args::Flag<'a>),
        File(u32, &'a Word),
    }
    let mut events: Vec<(u32, SetfaclEvent<'_, 'a>)> = scanned
        .flags
        .iter()
        .map(|flag| (flag.index, SetfaclEvent::Flag(flag)))
        .chain(
            scanned
                .operands
                .iter()
                .map(|(index, operand)| (*index, SetfaclEvent::File(*index, operand))),
        )
        .collect();
    // Stable, so options clustered in one word keep their order.
    events.sort_by_key(|(index, _)| *index);
    let mut operations = Vec::new();
    let (mut recursive, mut test, mut promote) = (false, false, false);
    let (mut collected, mut granted, mut saw_files) = (false, false, false);
    for (_, event) in events {
        match event {
            SetfaclEvent::Flag(flag) => {
                if std::mem::take(&mut saw_files) {
                    collected = false;
                    granted = false;
                }
                match flag.name {
                    // Both print and exit where they appear; files already
                    // processed keep their changes.
                    "-v" | "--version" | "-h" | "--help" => break,
                    "-R" | "--recursive" => recursive = true,
                    "-t" | "--test" => test = true,
                    "-d" | "--default" => promote = true,
                    "-b" | "--remove-all" | "-k" | "--remove-default" => collected = true,
                    "-m" | "--modify" | "-s" | "--set" | "-x" | "--remove" => {
                        collected = true;
                        granted = setfacl_other_write(flag, promote, granted);
                    }
                    // An ACL file's contents are not observed.
                    "-M" | "--modify-file" | "-X" | "--remove-file" | "--set-file" => {
                        collected = true;
                        granted = false;
                    }
                    "--restore" => saw_files = true,
                    _ => {}
                }
            }
            SetfaclEvent::File(index, operand) => {
                if !collected {
                    break;
                }
                saw_files = true;
                if !test {
                    operations.push((index, operand, recursive, granted));
                }
            }
        }
    }
    operations
}

/// Whether the access ACL's `other` entry grants write after one `-m`,
/// `--set` or `-x` ACL, given whether it did before. setfacl(1) spells the
/// entry `[d[efault]:]o[ther][:]:perms`, perms as `rwxX-` letters or one
/// octal digit; the ACL mask never limits it. `--set` replaces the access
/// ACL only when it names an access entry. An ACL that is not literal or a
/// removed `other` entry leaves the grant unproven.
fn setfacl_other_write(flag: &crate::models::args::Flag<'_>, promote: bool, granted: bool) -> bool {
    let Some(acl) = flag.value.as_ref().and_then(Word::as_literal) else {
        return false;
    };
    let access: Vec<Vec<&str>> = acl
        .split([',', '\n'])
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .filter_map(|entry| {
            let mut fields: Vec<_> = entry.split(':').collect();
            let default = matches!(fields[0], "d" | "default");
            if default {
                fields.remove(0);
            }
            (!default && !promote).then_some(fields)
        })
        .collect();
    let replaced = matches!(flag.name, "-s" | "--set") && !access.is_empty();
    let mut granted = granted && !replaced;
    for fields in access {
        if !matches!(fields.first(), Some(&("o" | "other"))) {
            continue;
        }
        let perms = match fields.as_slice() {
            _ if matches!(flag.name, "-x" | "--remove") => None,
            [_, perms] | [_, "", perms] => Some(*perms),
            _ => None,
        };
        granted = perms.is_some_and(|perms| match perms.as_bytes() {
            [digit] if digit.is_ascii_digit() => digit.wrapping_sub(b'0') & 2 != 0,
            _ => perms.contains('w'),
        });
    }
    granted
}
