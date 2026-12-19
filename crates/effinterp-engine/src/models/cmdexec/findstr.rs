//! Windows `findstr`, whose switches come from `findstr_option_catalogue.jsonl`
//! beside this module.

use effinterp_proto::{BoundaryClass, BoundaryReason, ProvenanceRef};

use super::windows_operand;
use crate::builder::PlanBuilder;
use crate::models::common::{
    boundary, filesystem_read_stdout_binding, fs_arg_effect, fs_full_no_spawn, program_input_attrs,
    stdin_stdout_binding, unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;

/// Windows `findstr` searches its file operands, or stdin when it has none,
/// and writes the selected lines to stdout. Microsoft documents all switches
/// before the search strings and filenames; `/c:` supplies one literal search
/// string, `/g:` reads search strings from a file, and `/f:` reads the names
/// of files to search from a file.
pub(super) struct Findstr;

/// The class of a findstr switch, from `findstr_option_catalogue.jsonl`.
/// `findstr_switch` answers it for a lowercased switch name without its
/// `:value`, given whether a value was attached.
#[derive(Clone, Copy)]
enum FindstrSwitch {
    /// `/?` prints usage and searches nothing.
    Help,
    /// `/m` prints the names of matching files instead of their lines.
    FilenameOnly,
    /// Switches that change which lines match (`/b`, `/i`, `/v`, ...).
    LineMatching,
    /// Switches that decorate each printed line (`/n`, `/o`).
    LineOutput,
    /// Switches that skip or admit files by attribute (`/p`, `/off[line]`).
    FileSkipping,
    /// `/s` also searches matching files in every subdirectory.
    /// Unsupported: the reads of those subdirectory files; the plan reads
    /// only the operands as written.
    SearchSubdirectories,
    /// `/c:` supplies one literal search string.
    SearchString,
    /// `/g:` reads search strings from a file.
    SearchStringsFile,
    /// `/f:` reads the names of the files to search from a file.
    FileListFile,
    /// `/d:` searches a semicolon-separated list of directories.
    DirectoryList,
    /// `/a:` sets the color of printed file names.
    ColorAttribute,
}

include!(concat!(env!("OUT_DIR"), "/findstr_options.rs"));

#[derive(Default)]
struct FindstrArguments {
    pattern: bool,
    help: bool,
    filename_only: bool,
    files: Vec<(u32, Word)>,
    auxiliary_files: Vec<(u32, Word)>,
    runtime_file_selection: bool,
    unknown: Vec<(u32, String)>,
}

fn findstr_arguments(argv: &[Word]) -> FindstrArguments {
    let mut arguments = FindstrArguments::default();
    for (index, word) in argv.iter().enumerate().skip(1) {
        let Some(text) = word.as_literal() else {
            if arguments.pattern {
                arguments.files.push((index as u32, word.clone()));
            } else {
                arguments.pattern = true;
            }
            continue;
        };
        if !arguments.pattern && text.starts_with('/') {
            let lower = text.to_ascii_lowercase();
            let (name, value) = lower
                .split_once(':')
                .map_or((lower.as_str(), None), |(name, value)| (name, Some(value)));
            match (findstr_switch(name, value.is_some()), value) {
                (Some(FindstrSwitch::Help), _) => arguments.help = true,
                (Some(FindstrSwitch::FilenameOnly), _) => arguments.filename_only = true,
                (
                    Some(
                        FindstrSwitch::LineMatching
                        | FindstrSwitch::LineOutput
                        | FindstrSwitch::FileSkipping
                        | FindstrSwitch::SearchSubdirectories,
                    ),
                    _,
                ) => {}
                (Some(FindstrSwitch::SearchString), _) => arguments.pattern = true,
                (Some(FindstrSwitch::SearchStringsFile), Some(file)) if !file.is_empty() => {
                    arguments
                        .auxiliary_files
                        .push((index as u32, Word::literal(file)));
                    arguments.pattern = true;
                }
                (Some(FindstrSwitch::FileListFile), Some(file)) if !file.is_empty() => {
                    arguments
                        .auxiliary_files
                        .push((index as u32, Word::literal(file)));
                    arguments.runtime_file_selection = true;
                }
                (Some(FindstrSwitch::DirectoryList), Some(directories))
                    if !directories.is_empty() =>
                {
                    arguments.runtime_file_selection = true;
                }
                // Microsoft documents the color attribute as two hexadecimal digits.
                (Some(FindstrSwitch::ColorAttribute), Some(color)) if color.len() == 2 => {}
                _ => arguments.unknown.push((index as u32, text.to_string())),
            }
            continue;
        }
        if arguments.pattern {
            arguments.files.push((index as u32, word.clone()));
        } else {
            arguments.pattern = true;
        }
    }
    arguments
}

impl CommandModel for Findstr {
    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process"]
    }

    fn id(&self) -> &'static str {
        "windows/findstr@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["findstr", "findstr.exe"]
    }

    fn causal_bindings(&self, argv: &[Word]) -> Vec<crate::models::ModelCausalBinding> {
        let arguments = findstr_arguments(argv);
        if arguments.help
            || !arguments.pattern
            || arguments.filename_only
            || arguments.runtime_file_selection
        {
            return Vec::new();
        }
        if arguments.files.is_empty() {
            vec![stdin_stdout_binding()]
        } else {
            // Search strings from `/g` decide which lines survive, while the
            // searched files supply those lines. Conservatively bind every
            // read so the searched file's bytes cannot disappear.
            vec![filesystem_read_stdout_binding()]
        }
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let arguments = findstr_arguments(ctx.argv);
        if arguments.help {
            fs_full_no_spawn(builder);
            return;
        }
        for (index, file) in arguments.auxiliary_files.iter().chain(&arguments.files) {
            fs_arg_effect(
                builder,
                ctx,
                model_node,
                *index,
                file,
                "filesystem.read",
                windows_operand(ctx, file),
                program_input_attrs(),
            );
        }
        if arguments.pattern && arguments.files.is_empty() && !arguments.runtime_file_selection {
            builder.note_stdin_consumed();
        }
        if !arguments.pattern {
            boundary(
                builder,
                model_node,
                BoundaryReason::MISSING_REQUIRED_ARGUMENTS,
                BoundaryClass::Unmodeled,
                &["filesystem"],
                "findstr names no search string",
            );
        }
        if arguments.runtime_file_selection {
            boundary(
                builder,
                model_node,
                BoundaryReason::MODEL_COVERAGE,
                BoundaryClass::Unmodeled,
                &["filesystem"],
                "findstr reads file names or directories that this invocation does not enumerate",
            );
        }
        fs_full_no_spawn(builder);
        unrecognized_arguments_boundary(builder, model_node, &["filesystem"], &arguments.unknown);
    }
}
