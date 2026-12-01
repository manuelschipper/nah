use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain, ProvenanceRef,
};

use crate::builder::PlanBuilder;
use crate::models::common::{Attrs, arg_effect, fs_full_no_spawn, program_input_attrs};
use crate::models::{CommandModel, InvocationCtx};
use crate::word::{Word, WordPart};

/// sudo's visudo(8): it copies the sudoers file (`/etc/sudoers`, or the file
/// named by `-f` or the operand), runs the editor named by SUDO_EDITOR, VISUAL
/// or EDITOR on the copy, and installs a changed copy in place. `-c` only
/// parses the file; `-h` and `-V` print and exit. Both modes follow the
/// sudoers include directives to files named only in the file's contents.
pub(super) struct Visudo;

impl CommandModel for Visudo {
    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process"]
    }

    fn id(&self) -> &'static str {
        "sudo/visudo@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["visudo"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
        let mut check = false;
        let mut file = None;
        let mut operands = Vec::new();
        let mut unknown = Vec::new();
        let mut options = true;
        let mut i = 1;
        while i < ctx.argv.len() {
            let word = &ctx.argv[i];
            match word.as_literal() {
                Some("--") if options => options = false,
                Some("--help" | "--version") if options => return,
                Some("--check") if options => check = true,
                Some("--file") if options => {
                    i += 1;
                    file = ctx.argv.get(i).map(|value| (i, value.clone()));
                    if file.is_none() {
                        unknown.push(((i - 1) as u32, "--file".into()));
                    }
                }
                Some("--no-includes" | "--owner" | "--perms" | "--quiet" | "--strict")
                    if options => {}
                Some(text) if options && text.starts_with("--file=") => {
                    file = Some((i, crate::models::args::strip_literal_prefix(word, 7)));
                }
                Some(text) if options && text.len() > 1 && text.starts_with('-') => {
                    for (at, flag) in text.char_indices().skip(1) {
                        match flag {
                            'h' | 'V' => return,
                            'c' => check = true,
                            'I' | 'O' | 'P' | 'q' | 's' => {}
                            'f' if at + 1 < text.len() => {
                                file = Some((
                                    i,
                                    crate::models::args::strip_literal_prefix(word, at + 1),
                                ));
                                break;
                            }
                            'f' => {
                                i += 1;
                                file = ctx.argv.get(i).map(|value| (i, value.clone()));
                                if file.is_none() {
                                    unknown.push(((i - 1) as u32, "-f".into()));
                                }
                            }
                            _ => {
                                unknown.push((i as u32, text.to_string()));
                                break;
                            }
                        }
                    }
                }
                None if options && word.literal_prefix().starts_with('-') => {
                    unknown.push((i as u32, word.render_raw()));
                }
                _ => operands.push(i),
            }
            i += 1;
        }
        if operands.len() > 1 {
            unknown.push((operands[1] as u32, "extra visudo operand".into()));
        }
        if !unknown.is_empty() {
            builder.argument_rejection(node, "visudo may reject these arguments");
            crate::models::common::unrecognized_arguments_boundary(
                builder,
                node,
                &["filesystem", "process"],
                &unknown,
            );
            if file.is_none() && operands.len() > 1 {
                return; // The file selection remains ambiguous.
            }
        }
        fs_full_no_spawn(builder);
        let (index, sudoers) = match (file, operands.first()) {
            (Some((index, file)), _) => (index, file),
            (None, Some(&index)) => (index, ctx.argv[index].clone()),
            (None, None) => (0, Word::literal("/etc/sudoers")),
        };
        let resource = ctx.resolve_fs_word(&sudoers);
        if check {
            arg_effect(
                builder,
                ctx,
                node,
                index as u32,
                "filesystem.read",
                resource,
                program_input_attrs(),
            );
        } else {
            // The editor is whatever SUDO_EDITOR, VISUAL or EDITOR names.
            ctx.nest_exec(
                builder,
                &[Word::new(vec![WordPart::Unknown])],
                ctx.cwd,
                None,
                &[node],
            );
            arg_effect(
                builder,
                ctx,
                node,
                index as u32,
                "filesystem.write",
                resource,
                Attrs::new(),
            );
        }
        builder.boundary_with_coverage(
            Boundary {
                reason: BoundaryReason::UNREAD_CONFIG,
                class: BoundaryClass::Unresolved,
                scope: BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: vec![Domain::new("filesystem")],
                provenance: vec![node],
                limit: None,
                detail: Some(
                    "sudoers include directives name further files visudo reads or edits".into(),
                ),
            },
            CoverageLevel::Partial,
        );
    }
}
