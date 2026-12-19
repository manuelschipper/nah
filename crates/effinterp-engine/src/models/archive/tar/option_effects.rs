use effinterp_proto::{ProvenanceRef, ResourceExpr};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::args::strip_literal_prefix;
use crate::models::common::{
    attrs, fs_arg_effect, operand_effect, program_input_attrs, program_output_attrs,
};
use crate::paths::{escape_fs_glob_path, filesystem_glob, is_absolute, resolve_fs_word_with_cwd};
use crate::value::unresolved_resource;
use crate::word::Word;

use super::super::ArchivePattern;
use super::arguments::{TarArguments, TarMemberList};
use super::options::Action;
use super::{TarDialect, TarMode, tar_option_boundary};

type Operand = (u32, Word);

#[derive(Default)]
pub(super) struct TarOptionFiles {
    index: Option<Operand>,
    volume_number: Option<Operand>,
    snapshot: Option<Operand>,
    directory_reads: Vec<(usize, u32, Word, bool)>,
}

impl TarArguments {
    pub(super) fn change_directory(
        &mut self,
        (builder, ctx, model_node): (&mut PlanBuilder, &InvocationCtx, ProvenanceRef),
        (index, value): Operand,
        option: bool,
    ) {
        // The first -C is spelled from the working directory; each later
        // relative one from the folder before it.
        let base = if self.directories.is_empty() {
            super::super::extraction::ExtractionBase::WorkingDirectory
        } else {
            super::super::extraction::ExtractionBase::Folder(self.member_cwd.take())
        };
        let folder =
            super::super::extraction::extraction_directory(builder, ctx, model_node, &value, base);
        self.member_cwd = Some(folder.resource);
        self.member_cwd_unwalked = folder.unwalked;
        self.directories.push((index, value.clone(), option));
        self.directory = Some((index, value));
    }

    pub(super) fn apply_option(
        &mut self,
        builder: &mut PlanBuilder,
        ctx: &InvocationCtx,
        model_node: ProvenanceRef,
        (index, name, action): (u32, &str, Action),
        value: Option<Operand>,
    ) -> bool {
        match action {
            Action::Display => return false,
            Action::Mode(mode) => {
                if self.mode.is_some_and(|previous| previous != mode)
                    && let Some((previous_index, spelling)) = &self.mode_source
                {
                    // Alternative TAR_OPTIONS values do not establish that
                    // their modes and the selected argv mode coexist.
                    if *previous_index == 0
                        && matches!(self.tar_options, Some(ResourceExpr::Union { .. }))
                    {
                        self.limit("TAR_OPTIONS");
                    } else {
                        tar_option_boundary(
                            builder,
                            ctx,
                            model_node,
                            index,
                            &format!("{name} conflicts with {spelling}"),
                        );
                        return false;
                    }
                }
                self.mode = Some(mode);
                self.mode_source = Some((index, name.into()));
            }
            Action::Silent => {}
            Action::Compression => self.decompresses = true,
            Action::Archive => {
                if self.dialect == TarDialect::Bsd {
                    self.archives.clear();
                } else if !self.archives.is_empty() {
                    self.binding_shape_known = false;
                    self.limit("--file/-f");
                }
                self.archives.extend(value);
            }
            Action::Directory => {
                let value = value.unwrap();
                if self.dialect == TarDialect::Bsd && value.1.as_literal() == Some("") {
                    tar_option_boundary(
                        builder,
                        ctx,
                        model_node,
                        index,
                        &format!("empty value for {name}"),
                    );
                    return false;
                }
                self.change_directory((builder, ctx, model_node), value, true);
            }
            Action::MemberList => {
                if self.dialect == TarDialect::Bsd && !self.member_lists.is_empty() {
                    if name != "-I" {
                        tar_option_boundary(
                            builder,
                            ctx,
                            model_node,
                            index,
                            &format!("{name} repeats the member list"),
                        );
                        return false;
                    }
                    self.member_lists.clear();
                }
                let (index, file) = value.unwrap();
                self.member_lists.push(TarMemberList {
                    index,
                    file,
                    recursive: self.recursion,
                    settings: self.list_settings,
                });
            }
            Action::ExcludeList => {
                let (index, file) = value.unwrap();
                // bsdtar opens this during option parsing. GNU names.c
                // queues it for name_next_elt, after argp can exit.
                if self.dialect == TarDialect::Bsd {
                    read_file(builder, ctx, model_node, index, &file, false);
                }
                self.exclude_lists.push((index, file));
                self.creation_exclude_lists
                    .push(self.creation_pattern(String::new()));
            }
            Action::Exclude => {
                let (index, pattern) = value.unwrap();
                if let Some(text) = pattern.as_literal() {
                    self.creation_excludes
                        .push((index, self.creation_pattern(text.into())));
                }
                if self.operands.is_empty() {
                    self.leading_excludes.push(pattern.clone());
                }
                self.excludes.push(pattern);
            }
            Action::Include => self.includes.push(value.unwrap().1),
            Action::AddMember => {
                let (index, word) = value.unwrap();
                self.add_operand(index, word);
            }
            Action::NoRecursion => self.recursion = false,
            Action::Recursion => self.recursion = true,
            Action::Stdout => self.to_stdout = true,
            Action::DirectoryLinks | Action::BsdHelpOrLinks => {
                self.dereference = true;
                self.follow_operands = false;
            }
            Action::OperandLinks => {
                self.dereference = false;
                self.follow_operands = true;
            }
            Action::AbsoluteNames => self.absolute_names = true,
            Action::KeepOld => self.keep_old_files = true,
            Action::Unlink => {
                self.may_unlink_existing = true;
                self.limit(name);
            }
            Action::PreservePermissions => self.preserve_permissions = true,
            Action::NoPreservePermissions => self.preserve_permissions = false,
            Action::Interactive => self.interactive = true,
            Action::RemoveFiles => self.remove_files = true,
            Action::ForceLocal => self.force_local = true,
            Action::StripComponents => {
                let (_, count) = value.unwrap();
                if let Some(count) = count.as_literal().and_then(|text| text.parse().ok()) {
                    self.strip_components = count;
                } else {
                    self.renames_members = true;
                    self.limit(name);
                }
            }
            Action::RenameMembers => {
                self.renames_members = true;
                self.limit(name);
            }
            Action::Substitute => {
                let (_, rule) = value.unwrap();
                if let Some(rule) = rule.as_literal() {
                    self.substitutions.push(rule.to_string());
                } else {
                    self.renames_members = true;
                    self.limit(name);
                }
            }
            Action::Compressor | Action::VolumeScript => {
                self.binding_shape_known = false;
                self.decompresses |= matches!(action, Action::Compressor);
                let key = if matches!(action, Action::Compressor) {
                    'I'
                } else {
                    self.multi_volume = true;
                    'F'
                };
                self.command_options
                    .spawned_commands
                    .insert(key, value.unwrap());
            }
            Action::VolumeLabel => self.volume_label = true,
            Action::CheckpointHook => {
                self.binding_shape_known = false;
                let (index, action) = value.unwrap();
                if action.literal_prefix().starts_with("exec=") {
                    self.command_options
                        .checkpoint_commands
                        .push((index, strip_literal_prefix(&action, 5)));
                } else if action.as_literal().is_none() {
                    self.command_options.spawns.push(name.into());
                }
            }
            Action::ExtractCommand => self.command_options.to_command = value,
            Action::RemoteTapeCommand => self.command_options.rmt_command = value,
            Action::RemoteShellCommand => self.command_options.rsh_command = value,
            Action::ReadNow | Action::MetadataNow | Action::DateOrFile | Action::DateSelection => {
                let (index, file) = value.unwrap();
                let date_or_file = matches!(action, Action::DateOrFile | Action::DateSelection);
                if !date_or_file || file.as_literal().is_none_or(date_is_path) {
                    read_file(
                        builder,
                        ctx,
                        model_node,
                        index,
                        &file,
                        !matches!(action, Action::ReadNow),
                    );
                }
                if matches!(action, Action::DateSelection | Action::MetadataNow) {
                    self.limit_selection(name);
                }
            }
            Action::PaxOption => {
                let (index, value) = value.unwrap();
                if let Some(text) = value.as_literal() {
                    // expand_pax_option in GNU tar.c expands braced values
                    // within each comma-separated assignment during argp.
                    for segment in text.split(',') {
                        if let Some(path) = segment
                            .split_once('=')
                            .and_then(|(_, value)| {
                                value
                                    .trim_start_matches(|ch: char| ch.is_ascii_whitespace())
                                    .strip_prefix('{')
                            })
                            .and_then(|value| value.strip_suffix('}'))
                            .filter(|value| date_is_path(value))
                        {
                            read_file(builder, ctx, model_node, index, &Word::literal(path), true);
                        }
                    }
                } else {
                    tar_option_boundary(
                        builder,
                        ctx,
                        model_node,
                        index,
                        "--pax-option may read a timestamp reference during option parsing",
                    );
                }
                self.binding_shape_known = false;
                self.limit(name);
            }
            Action::Snapshot => {
                self.files.snapshot = value;
                self.limit_selection(name);
            }
            Action::Index => self.files.index = value,
            Action::VolumeNumber => self.files.volume_number = value,
            Action::ReadIgnoreFiles | Action::CheckTags => {
                let metadata = matches!(action, Action::CheckTags);
                let first = self.operands.len();
                match value {
                    Some((index, file)) => self
                        .files
                        .directory_reads
                        .push((first, index, file, metadata)),
                    None => {
                        let files = if name == "--exclude-vcs-ignores" {
                            &[".cvsignore", ".gitignore", ".bzrignore", ".hgignore"][..]
                        } else {
                            &["CACHEDIR.TAG"][..]
                        };
                        self.files.directory_reads.extend(
                            files
                                .iter()
                                .map(|file| (first, index, Word::literal(*file), false)),
                        );
                    }
                }
                self.limit_selection(name);
            }
            Action::Verify => self.verify = true,
            Action::Selection => {
                self.apply_creation_setting(name);
                self.limit_selection(name);
            }
            Action::MultiVolume | Action::Limited => {
                self.multi_volume |= matches!(action, Action::MultiVolume);
                self.binding_shape_known = false;
                self.limit(name);
            }
            Action::Wildcards => {
                self.apply_creation_setting(name);
                self.wildcards = true;
                self.matching_known = false;
                self.limit(name);
            }
            Action::BsdLong => {
                unreachable!("the argument parser expands -W before applying options")
            }
        }
        true
    }

    fn creation_pattern(&self, text: String) -> ArchivePattern {
        let mut pattern = self
            .matching
            .clone()
            .unwrap_or_else(|| ArchivePattern::glob(String::new()));
        pattern.text = text;
        pattern.match_prefix = self.recursion;
        pattern
    }

    fn apply_creation_setting(&mut self, name: &str) {
        match name {
            "--null" => {
                self.list_settings.null = true;
                self.list_settings.verbatim = true;
            }
            "--no-null" => {
                self.list_settings.null = false;
                self.list_settings.verbatim = false;
            }
            "--verbatim-files-from" => self.list_settings.verbatim = true,
            "--no-verbatim-files-from" => self.list_settings.verbatim = false,
            "--unquote" => self.list_settings.unquote = true,
            "--no-unquote" => self.list_settings.unquote = false,
            _ => {
                let matching = self
                    .matching
                    .get_or_insert_with(|| ArchivePattern::glob(String::new()));
                match name {
                    "--anchored" => matching.anchored = true,
                    "--no-anchored" => matching.anchored = false,
                    "--wildcards" => matching.wildcards = true,
                    "--no-wildcards" => matching.wildcards = false,
                    "--wildcards-match-slash" => matching.match_slash = true,
                    "--no-wildcards-match-slash" => matching.match_slash = false,
                    "--ignore-case" => matching.ignore_case = true,
                    "--no-ignore-case" => matching.ignore_case = false,
                    _ => {}
                }
            }
        }
    }

    pub(super) fn limit(&mut self, name: &str) {
        if !self.limits.iter().any(|limit| limit == name) {
            self.limits.push(name.into());
        }
    }

    pub(super) fn limit_selection(&mut self, name: &str) {
        self.matching_known = false;
        self.selection_known = false;
        self.limit(name);
    }

    pub(super) fn emit_option_files(
        &self,
        builder: &mut PlanBuilder,
        ctx: &InvocationCtx,
        model_node: ProvenanceRef,
    ) {
        let snapshot = self
            .files
            .snapshot
            .as_ref()
            .filter(|_| self.mode == Some(TarMode::Create));
        for (index, file) in self.files.volume_number.iter().chain(snapshot) {
            read_file(builder, ctx, model_node, *index, file, false);
        }
        for (index, file) in self
            .files
            .index
            .iter()
            .chain(&self.files.volume_number)
            .chain(snapshot)
        {
            operand_effect(
                builder,
                ctx,
                model_node,
                *index,
                file,
                "filesystem.write",
                program_output_attrs(),
            );
        }
        if self.mode.is_none() {
            return;
        }
        if let Some((index, directory)) = &self.directory
            && let Some(cwd) = &self.member_cwd
        {
            fs_arg_effect(
                builder,
                ctx,
                model_node,
                *index,
                directory,
                "filesystem.read",
                cwd.clone(),
                attrs(&[("metadata", true)]),
            );
        }
        for (index, file) in self
            .member_lists
            .iter()
            .filter(|_| !self.mode.is_some_and(TarMode::writes_members))
            .map(|list| (list.index, &list.file))
            .chain(
                self.exclude_lists
                    .iter()
                    .filter(|_| {
                        self.dialect == TarDialect::Gnu
                            && !self.mode.is_some_and(TarMode::writes_members)
                    })
                    .map(|(index, file)| (*index, file)),
            )
        {
            if file.as_literal() != Some("-") {
                read_file(builder, ctx, model_node, index, file, false);
            }
        }
        if !self.mode.is_some_and(TarMode::writes_members) {
            return;
        }
        for (first, index, file, metadata) in &self.files.directory_reads {
            for (_, root, cwd, recursive) in &self.operands[*first..] {
                let resource = match file.as_literal() {
                    Some(path) if is_absolute(path) => ctx.resolve_fs_word(file),
                    Some(path) => {
                        let root = resolve_fs_word_with_cwd(root, cwd.clone());
                        if *recursive {
                            filesystem_glob(
                                &format!("**/{}", escape_fs_glob_path(path)),
                                Some(root),
                                ctx.nest.path_platform,
                            )
                        } else {
                            resolve_fs_word_with_cwd(file, Some(root))
                        }
                    }
                    None => unresolved_resource("filesystem"),
                };
                fs_arg_effect(
                    builder,
                    ctx,
                    model_node,
                    *index,
                    file,
                    "filesystem.read",
                    resource,
                    read_attrs(*metadata),
                );
            }
            if !self.member_lists.is_empty() {
                fs_arg_effect(
                    builder,
                    ctx,
                    model_node,
                    *index,
                    file,
                    "filesystem.read",
                    unresolved_resource("filesystem"),
                    read_attrs(*metadata),
                );
            }
        }
    }
}

fn date_is_path(text: &str) -> bool {
    text.starts_with(['/', '.']) || is_absolute(text)
}

pub(super) fn read_file(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: u32,
    file: &Word,
    metadata: bool,
) {
    operand_effect(
        builder,
        ctx,
        model_node,
        index,
        file,
        "filesystem.read",
        read_attrs(metadata),
    );
}

fn read_attrs(metadata: bool) -> crate::models::common::Attrs {
    if metadata {
        attrs(&[("metadata", true)])
    } else {
        program_input_attrs()
    }
}
