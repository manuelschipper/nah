use effinterp_proto::{BoundaryClass, BoundaryReason, OsDialect, ProvenanceRef};

use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, scan_with_prefix_table};
use crate::models::common::{
    fs_arg_effect, fs_full_no_spawn, operand_effect, program_input_attrs,
    unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx};
use crate::paths::resolve_fs_word_with_cwd;

const GNU_PATCH_LONG_OPTIONS: &[&str] = &[
    "--backup",
    "--prefix",
    "--context",
    "--directory",
    "--ifdef",
    "--ed",
    "--remove-empty-files",
    "--force",
    "--fuzz",
    "--get",
    "--input",
    "--ignore-whitespace",
    "--merge",
    "--normal",
    "--forward",
    "--output",
    "--strip",
    "--reject-file",
    "--reverse",
    "--quiet",
    "--silent",
    "--batch",
    "--set-time",
    "--unified",
    "--version",
    "--version-control",
    "--debug",
    "--basename-prefix",
    "--suffix",
    "--set-utc",
    "--dry-run",
    "--verbose",
    "--binary",
    "--help",
    "--backup-if-mismatch",
    "--no-backup-if-mismatch",
    "--posix",
    "--quoting-style",
    "--reject-format",
    "--read-only",
    "--follow-symlinks",
];

const BSD_PATCH_LONG_OPTIONS: &[&str] = &[
    "--backup",
    "--backup-if-mismatch",
    "--basename-prefix",
    "--batch",
    "--check",
    "--context",
    "--debug",
    "--directory",
    "--dry-run",
    "--ed",
    "--force",
    "--forward",
    "--fuzz",
    "--get",
    "--help",
    "--ifdef",
    "--input",
    "--ignore-whitespace",
    "--no-backup-if-mismatch",
    "--normal",
    "--output",
    "--prefix",
    "--quiet",
    "--quoting-style",
    "--reject-file",
    "--remove-empty-files",
    "--reverse",
    "--set-time",
    "--set-utc",
    "--silent",
    "--strip",
    "--suffix",
    "--unified",
    "--version",
    "--version-control",
    "--posix",
    "--binary",
    "--verbose",
];

/// The patch command plans writes for explicit targets. Targets named only in
/// the patch input leave a boundary.
pub(super) struct PatchCommand;

impl CommandModel for PatchCommand {
    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process"]
    }

    fn id(&self) -> &'static str {
        "util/patch@v1"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["patch"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        const SPEC: FlagSpec<'static> = FlagSpec {
            allow_abbreviation: false,
            value_flags: &[
                "-B",
                "--prefix",
                "-D",
                "--ifdef",
                "-d",
                "--directory",
                "-F",
                "--fuzz",
                "-g",
                "--get",
                "-i",
                "--input",
                "-o",
                "--output",
                "-p",
                "--strip",
                "-r",
                "--reject-file",
                "-V",
                "--version-control",
                "-x",
                "--debug",
                "-Y",
                "--basename-prefix",
                "-z",
                "--suffix",
                "--quoting-style",
            ],
            known_flags: &[
                "-b",
                "--backup",
                "-C",
                "--check",
                "--dry-run",
                "-c",
                "--context",
                "-E",
                "--remove-empty-files",
                "-e",
                "--ed",
                "-f",
                "--force",
                "-l",
                "--ignore-whitespace",
                "-N",
                "--forward",
                "-n",
                "--normal",
                "--posix",
                "-R",
                "--reverse",
                "-s",
                "--quiet",
                "--silent",
                "-t",
                "--batch",
                "-T",
                "--set-time",
                "-u",
                "--unified",
                "-v",
                "--version",
                "--help",
            ],
        };
        let bsd_check = ctx.utility_dialect(builder) == OsDialect::Macos;
        let names = if bsd_check {
            BSD_PATCH_LONG_OPTIONS
        } else {
            GNU_PATCH_LONG_OPTIONS
        };
        let scanned = scan_with_prefix_table(ctx.argv, &SPEC, true, names);
        let mut unknown = scanned.unknown_flags.clone();
        let mode = |names: &[&str]| {
            scanned.flags.iter().any(|flag| {
                names.contains(&flag.name)
                    && (!flag.name.starts_with("--")
                        || ctx.argv[flag.index as usize]
                            .as_literal()
                            .is_some_and(|word| !word.contains('=')))
            })
        };
        unknown.extend(
            scanned
                .flags
                .iter()
                .filter(|flag| {
                    matches!(flag.name, "-C" | "--check") && !bsd_check
                        || matches!(flag.name, "--check" | "--dry-run" | "--help" | "--version")
                            && ctx.argv[flag.index as usize]
                                .as_literal()
                                .is_none_or(|word| word.contains('='))
                })
                .map(|flag| (flag.index, flag.name.to_string())),
        );
        unknown.extend(
            scanned
                .operands
                .iter()
                .skip(2)
                .map(|(index, operand)| (*index, operand.render_raw())),
        );
        fs_full_no_spawn(builder);
        unrecognized_arguments_boundary(builder, model_node, &["filesystem"], &unknown);
        if mode(&["--help", "-v", "--version"]) {
            return;
        }
        if !unknown.is_empty() {
            builder.argument_rejection(model_node, "patch may reject these arguments");
        }

        let directory = scanned
            .value_of(&["-d", "--directory"])
            .map(|word| ctx.resolve_fs_word(word));
        let target = scanned.operands.first().copied();
        let patch_file = scanned
            .values_of(&["-i", "--input"])
            .into_iter()
            .last()
            .or_else(|| scanned.operands.get(1).copied());
        if let Some((index, patch_file)) = patch_file
            && patch_file.as_literal() != Some("-")
        {
            operand_effect(
                builder,
                ctx,
                model_node,
                index,
                patch_file,
                "filesystem.read",
                program_input_attrs(),
            );
        }

        if let Some((index, target)) = target {
            let resource =
                resolve_fs_word_with_cwd(target, directory.clone().or_else(|| ctx.cwd_resource()));
            fs_arg_effect(
                builder,
                ctx,
                model_node,
                index,
                target,
                "filesystem.read",
                resource.clone(),
                program_input_attrs(),
            );
            if mode(&["--dry-run"]) || bsd_check && mode(&["-C", "--check"]) {
                return;
            }
            let output = scanned.values_of(&["-o", "--output"]).into_iter().last();
            if let Some((output_index, output)) = output {
                if output.as_literal() != Some("-") {
                    operand_effect(
                        builder,
                        ctx,
                        model_node,
                        output_index,
                        output,
                        "filesystem.write",
                        Default::default(),
                    );
                }
            } else {
                fs_arg_effect(
                    builder,
                    ctx,
                    model_node,
                    index,
                    target,
                    "filesystem.write",
                    resource,
                    Default::default(),
                );
            }
        } else {
            crate::models::common::boundary(
                builder,
                model_node,
                BoundaryReason::DYNAMIC_SOURCE,
                BoundaryClass::Unresolved,
                &["filesystem"],
                if patch_file.is_some() {
                    "patch target is selected by file names in the patch input"
                } else {
                    "patch target is selected by file names in standard input"
                },
            );
        }
    }
}
