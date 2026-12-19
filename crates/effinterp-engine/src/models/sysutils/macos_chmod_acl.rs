use effinterp_proto::{AttrValue, BoundaryClass, BoundaryReason, OsDialect, ProvenanceRef};

use super::exact_metadata_effect;
use crate::builder::PlanBuilder;
use crate::models::common::{
    Attrs, boundary, fs_full_no_spawn, operand_effect, system_directory_program,
};
use crate::models::{CommandModel, InvocationCtx, ModelCausalBinding};
use crate::word::Word;

/// Adds macOS chmod ACL edits and native long-option rejection to the
/// compiled GNU grammar in `coreutils/chmod@v1`.
pub(in crate::models) fn with_macos_chmod_acl(
    owner: Box<dyn CommandModel>,
) -> Box<dyn CommandModel> {
    Box::new(MacosChmodAcl { owner })
}

struct MacosChmodAcl {
    owner: Box<dyn CommandModel>,
}

impl CommandModel for MacosChmodAcl {
    fn domains(&self) -> &'static [&'static str] {
        self.owner.domains()
    }

    fn id(&self) -> &'static str {
        self.owner.id()
    }

    fn command_names(&self) -> &'static [&'static str] {
        self.owner.command_names()
    }

    fn declaration_digest(&self) -> Option<&str> {
        self.owner.declaration_digest()
    }

    fn matches_subcommand(&self, argv: &[Word], name: &str) -> bool {
        self.owner.matches_subcommand(argv, name)
    }

    fn records_process(&self) -> bool {
        self.owner.records_process()
    }

    fn stdout_value_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        self.owner.stdout_value_bindings(argv)
    }

    fn causal_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        self.owner.causal_bindings(argv)
    }

    fn descriptor_operands(&self, argv: &[Word]) -> Vec<(u32, Word)> {
        self.owner.descriptor_operands(argv)
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let dialect = ctx.utility_dialect(builder);
        if dialect == OsDialect::Macos
            && system_directory_program(builder, &ctx.argv[0])
            && macos_rejects_long_option(ctx.argv)
        {
            builder.argument_rejection(model_node, "macOS chmod rejects GNU long options");
        }
        let edit = (dialect != OsDialect::Linux)
            .then(|| macos_acl_edit(ctx.argv, dialect == OsDialect::Macos))
            .flatten();
        let Some(edit) = edit else {
            self.owner.apply(builder, ctx, model_node);
            return;
        };
        if edit.rejected_option {
            builder.argument_rejection(model_node, "unrecognized macOS chmod option");
        }
        // An ACL entry grants or revokes access the way a mode bit does, so
        // the edit is a permission change (acl(5)).
        let mut attributes: Attrs = [
            ("action".into(), AttrValue::String("chmod".into())),
            ("acl_edit".into(), AttrValue::Bool(true)),
        ]
        .into_iter()
        .collect();
        if edit.follow_final_link {
            attributes.insert("follow_final_link".into(), AttrValue::Bool(true));
        }
        if edit.recursive {
            attributes.insert("recursive".into(), AttrValue::Bool(true));
        }
        // The entry still specifies a grant if chmod rejects a leading option.
        let certified = edit.accepted && edit.world_write.is_some();
        if certified && edit.world_write == Some(true) {
            attributes.insert("world_write".into(), AttrValue::Bool(true));
        }
        for (index, file) in edit.files {
            if certified {
                exact_metadata_effect(builder, ctx, model_node, index, file, attributes.clone());
            } else {
                operand_effect(
                    builder,
                    ctx,
                    model_node,
                    index,
                    file,
                    "filesystem.metadata",
                    attributes.clone(),
                );
            }
        }
        fs_full_no_spawn(builder);
        if !certified {
            boundary(
                builder,
                model_node,
                BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                BoundaryClass::Unmodeled,
                &["filesystem"],
                "chmod ACL edit is not understood",
            );
        }
    }
}

/// Whether macOS chmod stops with a usage error on a GNU long option such as
/// `--rec`. file_cmds' chmod.c reads options with getopt(3), which has no long
/// options: `--rec` is the option letter `-`, which it rejects. Options come
/// first, up to `--` or the first other word; a word such as `-w` is a mode,
/// which ends them too.
fn macos_rejects_long_option(argv: &[Word]) -> bool {
    for word in &argv[1..] {
        let Some(text) = word.as_literal() else {
            return false;
        };
        if text.len() > 2 && text.starts_with("--") {
            return true;
        }
        match text.strip_prefix('-') {
            Some(letters)
                if !letters.is_empty()
                    && letters.chars().all(|letter| "fhvRHLP".contains(letter)) => {}
            _ => return false,
        }
    }
    false
}

/// A macOS chmod ACL edit and the files it applies to.
struct MacosAclEdit<'a> {
    /// Whether chmod accepts the edit's options and position; false when a
    /// word it validates is not literal.
    accepted: bool,
    rejected_option: bool,
    recursive: bool,
    follow_final_link: bool,
    /// Whether the edit adds an entry granting everyone write; `None` when
    /// the entries are not ones this model understands.
    world_write: Option<bool>,
    files: Vec<(u32, &'a Word)>,
}

/// The ACL edit in a macOS chmod invocation, read the way file_cmds'
/// chmod.c reads it. Options from `fhvRHLP` come first, up to `--` or the
/// first other word. That word is an ACL edit when it is `+a` (add), `-a`
/// (remove) or `=a` (rewrite), followed by any number of `i` (the entry is
/// marked inherited) and then optionally `#`, which ends the modifiers and
/// takes the next word as the entry's position. `-a#` removes by position
/// alone; every other form takes the entries next. Every later word is a
/// file. Anything else is left to the mode grammar, and so is an edit chmod
/// rejects before changing anything: another modifier letter, `-R` with
/// `-h`, or a literal position it cannot read.
fn macos_acl_edit(argv: &[Word], macos: bool) -> Option<MacosAclEdit<'_>> {
    let mut index = 1;
    let (mut recursive, mut no_follow) = (false, false);
    let mut rejected_option = false;
    loop {
        let text = argv.get(index)?.as_literal()?;
        if text == "--" {
            index += 1;
            break;
        }
        match text.strip_prefix('-') {
            Some(letters)
                if !letters.is_empty()
                    && letters.chars().all(|letter| "fhvRHLP".contains(letter)) =>
            {
                recursive |= letters.contains('R');
                no_follow |= letters.contains('h');
            }
            // Apple getopt stops on a mode letter or a separate ACL selector.
            Some(letters)
                if macos
                    && letters
                        .chars()
                        .find(|letter| !"fhvRHLP".contains(*letter))
                        .is_some_and(|letter| !"ACEINVXaginorstuwx".contains(letter)) =>
            {
                rejected_option = true;
            }
            _ => break,
        }
        index += 1;
    }
    let edit = argv.get(index)?.as_literal()?;
    let (operation, suffix) = match edit.as_bytes() {
        [operation @ (b'+' | b'-' | b'='), b'a', ..] => (*operation, &edit[2..]),
        _ => return None,
    };
    let ordered = match suffix.trim_start_matches('i') {
        "" => false,
        rest if rest.starts_with('#') => true,
        _ => return None,
    };
    if recursive && no_follow {
        return None;
    }
    index += 1;
    let mut accepted = true;
    if ordered {
        match argv.get(index)?.as_literal() {
            Some(position) if !macos_acl_position(position) => return None,
            Some(_) => {}
            None => accepted = false,
        }
        index += 1;
    }
    let world_write = if operation == b'-' && ordered {
        Some(false)
    } else {
        index += 1;
        argv.get(index - 1)?
            .as_literal()
            .and_then(macos_acl_grants_everyone_write)
            // Removing entries never grants access.
            .map(|granted| granted && operation != b'-')
    };
    let files: Vec<_> = (index..argv.len())
        .map(|index| (index as u32, &argv[index]))
        .collect();
    (!files.is_empty()).then_some(MacosAclEdit {
        accepted,
        rejected_option,
        recursive,
        follow_final_link: !no_follow,
        world_write,
        files,
    })
}

/// Whether chmod accepts `text` as an ACL entry position: `strtol(text,
/// &end, 0)` must consume all of it without overflow and give 0 through
/// `ACL_MAX_ENTRIES` (128). Leading whitespace and a sign are allowed, `0x`
/// selects hex and a leading `0` octal; an empty word converts nothing and
/// reads as 0.
fn macos_acl_position(text: &str) -> bool {
    if text.is_empty() {
        return true;
    }
    let rest = text.trim_start_matches([' ', '\t', '\n', '\x0b', '\x0c', '\r']);
    let (negative, rest) = match rest.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, rest.strip_prefix('+').unwrap_or(rest)),
    };
    let (digits, radix) = match rest.strip_prefix("0x").or(rest.strip_prefix("0X")) {
        Some(hex) if hex.starts_with(|digit: char| digit.is_ascii_hexdigit()) => (hex, 16),
        _ if rest.starts_with('0') => (rest, 8),
        _ => (rest, 10),
    };
    !digits.is_empty()
        && digits.chars().all(|digit| digit.is_digit(radix))
        && u64::from_str_radix(digits, radix)
            .is_ok_and(|position| position <= 128 && (!negative || position == 0))
}

/// Whether chmod's ACL argument grants everyone write: chmod.c's
/// `parse_acl_entries` reads one entry per line and skips empty lines.
/// `None` when an entry is not one chmod accepts, or there is none.
fn macos_acl_grants_everyone_write(acl: &str) -> Option<bool> {
    let mut entries = acl.split('\n').filter(|entry| !entry.is_empty()).peekable();
    entries.peek()?;
    entries.try_fold(false, |granted, entry| {
        Some(granted | macos_ace_grants_everyone_write(entry)?)
    })
}

/// Whether a chmod(1) ACL entry grants everyone write to the file it is
/// applied to, read the way chmod_acl.c's `parse_entry` reads it. After an
/// optional `user:` or `group:` prefix, the name ends at the first `:` when
/// the rest holds one and at the first space otherwise; the tag, `allow` or
/// `deny`, ends at the next `:` or space; the rest is a comma-separated list
/// of permissions and flags whose empty fields are skipped, and which must
/// name at least one. `None` when the entry is not one chmod accepts. Write
/// means changing contents or entries, or the ACL or owner that decide who
/// may; an `only_inherit` entry applies only to files created later.
fn macos_ace_grants_everyone_write(entry: &str) -> Option<bool> {
    const PERMISSIONS: [&str; 22] = [
        "read",
        "write",
        "append",
        "execute",
        "list",
        "search",
        "add_file",
        "add_subdirectory",
        "delete_child",
        "delete",
        "readattr",
        "writeattr",
        "readextattr",
        "writeextattr",
        "readsecurity",
        "writesecurity",
        "chown",
        "file_inherit",
        "directory_inherit",
        "limit_inherit",
        "only_inherit",
        "inherited",
    ];
    const WRITE: [&str; 7] = [
        "write",
        "append",
        "add_file",
        "add_subdirectory",
        "delete_child",
        "writesecurity",
        "chown",
    ];
    // The group every user belongs to, by name or by its fixed UUID.
    const EVERYONE: [&str; 2] = ["everyone", "abcdefab-cdef-abcd-efab-cdef0000000c"];
    let entry = entry
        .strip_prefix("user:")
        .or_else(|| entry.strip_prefix("group:"))
        .unwrap_or(entry);
    let delimiter = if entry.contains(':') { ':' } else { ' ' };
    let (name, rest) = entry.split_once(delimiter)?;
    let (kind, permissions) = rest.split_once([':', ' '])?;
    let allow = match kind {
        "allow" => true,
        "deny" => false,
        _ => return None,
    };
    let permissions: Vec<&str> = permissions
        .split(',')
        .filter(|permission| !permission.is_empty())
        .collect();
    if name.is_empty()
        || permissions.is_empty()
        || !permissions
            .iter()
            .all(|permission| PERMISSIONS.contains(permission))
    {
        return None;
    }
    Some(
        allow
            && EVERYONE.contains(&name.to_ascii_lowercase().as_str())
            && !permissions.contains(&"only_inherit")
            && permissions
                .iter()
                .any(|permission| WRITE.contains(permission)),
    )
}
