use effinterp_proto::{AttrValue, ProvenanceRef};

use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, scan_with_value_indices};
use crate::models::common::{
    ARCHIVE_PATH_MODE, EXTRACTS_ARCHIVE, archive_member_output_attrs, arg_effect, concrete_fs_path,
    fs_arg_effect, fs_full_no_spawn, operand_effect, unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;

use super::extraction::{ExtractionBase, extraction_directory, note_extracted_entries};
use crate::paths::resolve_fs_word_with_cwd;

/// Extracted member names come from the archive; the selected directory is
/// the write target even when no archive file is named (`cpio -i < archive`).
pub(in crate::models) fn with_cpio_extract(owner: Box<dyn CommandModel>) -> Box<dyn CommandModel> {
    Box::new(CpioExtract { owner })
}

struct CpioExtract {
    owner: Box<dyn CommandModel>,
}

impl CommandModel for CpioExtract {
    fn id(&self) -> &'static str {
        self.owner.id()
    }

    fn command_names(&self) -> &'static [&'static str] {
        self.owner.command_names()
    }

    fn domains(&self) -> &'static [&'static str] {
        self.owner.domains()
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

    fn stdout_value_bindings(&self, argv: &[Word]) -> Vec<crate::models::ModelCausalBinding> {
        self.owner.stdout_value_bindings(argv)
    }

    fn causal_bindings(&self, argv: &[Word]) -> Vec<crate::models::ModelCausalBinding> {
        self.owner.causal_bindings(argv)
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let dialect = ctx.os_dialect(builder);
        let mut value_flags = vec![
            "-D",
            "--directory",
            "-F",
            "--file",
            "-I",
            "-O",
            "-H",
            "--format",
            "-E",
            "--pattern-file",
            "-R",
            "--owner",
            "-M",
            "--message",
            "-C",
            "--io-size",
            "--block-size",
            "--rsh-command",
            "-W",
            "--warning",
            "--rename-batch-file",
        ];
        let mut found_mode = false;
        let mut unknown = Vec::new();
        let mut reads = Vec::new();
        let mut targets = Vec::new();
        // macOS ships bsdcpio; Linux uses GNU syntax. With no host dialect,
        // retain every extraction either reading permits, deduplicating the
        // same resource. In BSD syntax -f consumes its pattern, including -t.
        for bsd in [false, true] {
            if dialect == effinterp_proto::OsDialect::Linux && bsd
                || dialect == effinterp_proto::OsDialect::Macos && !bsd
            {
                continue;
            }
            if bsd {
                value_flags.extend(["-f", "--passphrase"]);
            }
            let mut known_flags = vec![
                "-i",
                "--extract",
                "-t",
                "--list",
                // Both dialects also have --link, so --l and --li
                // cannot be resolved to --list by this option table.
                "--link",
                "-d",
                "--make-directories",
                "-v",
                "--verbose",
                "-u",
                "--unconditional",
                "-m",
                "--preserve-modification-time",
                "-b",
                "-c",
                "-f",
                "--nonmatching",
                "-n",
                "-r",
                "-s",
                "-S",
                "-B",
                "-V",
                "-0",
            ];
            if bsd {
                known_flags.push("--insecure");
            } else {
                known_flags.extend(["--absolute-filenames", "--no-absolute-filenames"]);
            }
            let spec = FlagSpec {
                allow_abbreviation: true,
                value_flags: &value_flags,
                known_flags: &known_flags,
            };
            let mut scanned = scan_with_value_indices(ctx.argv, &spec, true);
            // Both dialects stop options at the first member pattern; later
            // -t and -D words are patterns too.
            if let Some(end) = scanned.operands.first().map(|(index, _)| *index as usize) {
                scanned = scan_with_value_indices(&ctx.argv[..end], &spec, true);
            }
            let long_modes = scanned.values_of(&["-W"]);
            let bsd_extract = bsd
                && long_modes.iter().any(|(_, word)| {
                    word.as_literal()
                        .is_some_and(|name| !name.is_empty() && "extract".starts_with(name))
                });
            let bsd_list = bsd
                && long_modes
                    .iter()
                    .any(|(_, word)| word.as_literal() == Some("list"));
            if !scanned.has(&["-i", "--extract", "-t", "--list"]) && !bsd_extract && !bsd_list {
                continue;
            }
            found_mode = true;
            unknown.extend(scanned.unknown_flags.iter().cloned());
            // BSD -W invokes a long option. Until its nested syntax is read,
            // a following -t is not proven to be a listing switch either.
            unknown.extend(
                scanned
                    .flags
                    .iter()
                    .filter(|flag| flag.name == "--rsh-command" || bsd && flag.name == "-W")
                    .map(|flag| (flag.index, flag.name.to_string())),
            );
            for (index, word) in scanned.values_of(&[
                "-F",
                "--file",
                "-I",
                "-E",
                "--pattern-file",
                "--rename-batch-file",
            ]) {
                let read = (index, word.clone());
                if !reads.contains(&read) {
                    reads.push(read);
                }
            }
            let list = scanned.flags.iter().any(|flag| match flag.name {
                "-t" => true,
                "--list" => matches!(
                    ctx.argv[flag.index as usize].as_literal(),
                    Some("--lis" | "--list")
                ),
                _ => false,
            });
            if !list && scanned.has(&["--list"]) {
                unknown.push((0, "cpio listing mode does not take a value".into()));
            }
            if bsd_list || list && !(bsd && scanned.has(&["-W"])) {
                continue;
            }
            let directory = scanned.values_of(&["-D", "--directory"]);
            let here = Word::literal(".");
            let (index, word) = directory.last().copied().unwrap_or((0, &here));
            let directory = extraction_directory(
                builder,
                ctx,
                model_node,
                word,
                ExtractionBase::WorkingDirectory,
            );
            let target = directory.scope();
            let escapes = if bsd {
                scanned.has(&["--insecure"])
                    || long_modes.iter().any(|(_, word)| {
                        word.as_literal()
                            .is_some_and(|name| !name.is_empty() && "insecure".starts_with(name))
                    })
            } else {
                // GNU keeps absolute filenames by default. The last switch
                // wins when the invocation requests both readings.
                scanned
                    .flags
                    .iter()
                    .rev()
                    .find(|flag| {
                        matches!(
                            flag.name,
                            "--absolute-filenames" | "--no-absolute-filenames"
                        )
                    })
                    .is_none_or(|flag| flag.name == "--absolute-filenames")
            };
            let mut attrs = directory.mark(archive_member_output_attrs());
            if escapes {
                attrs.insert("archive_extraction".into(), AttrValue::Bool(true));
                attrs.insert(
                    ARCHIVE_PATH_MODE.into(),
                    AttrValue::String("absolute".into()),
                );
                attrs.insert("recursive".into(), AttrValue::Bool(true));
                if scanned.unknown_flags.is_empty()
                    && !scanned.has(&["-r", "--rename-batch-file"])
                    && let Some((_, archive)) = scanned.values_of(&["-F", "--file", "-I"]).last()
                    && !matches!(archive.as_literal(), Some("-" | ""))
                    && let Some(path) = concrete_fs_path(&ctx.resolve_fs_word(archive))
                {
                    attrs.insert(EXTRACTS_ARCHIVE.into(), AttrValue::String(path));
                }
            }
            if !targets.iter().any(|(_, _, previous, previous_attrs)| {
                *previous == target && *previous_attrs == attrs
            }) {
                targets.push((index, word.clone(), target, attrs));
            }
        }
        if !found_mode {
            self.owner.apply(builder, ctx, model_node);
            return;
        }
        fs_full_no_spawn(builder);
        unknown.sort();
        unknown.dedup();
        unrecognized_arguments_boundary(builder, model_node, self.domains(), &unknown);
        for (index, word) in reads {
            operand_effect(
                builder,
                ctx,
                model_node,
                index,
                &word,
                "filesystem.read",
                Default::default(),
            );
        }
        for (index, word, target, attrs) in targets {
            // cpio does not make its -D directory.
            note_extracted_entries(
                builder,
                &resolve_fs_word_with_cwd(&word, ctx.cwd_resource()),
                None,
                false,
            );
            if ctx.tracks_host_context_environment() {
                fs_arg_effect(
                    builder,
                    ctx,
                    model_node,
                    index,
                    &word,
                    "filesystem.write",
                    target,
                    attrs,
                );
            } else {
                arg_effect(
                    builder,
                    ctx,
                    model_node,
                    0,
                    "filesystem.write",
                    target,
                    attrs,
                );
            }
        }
    }
}
