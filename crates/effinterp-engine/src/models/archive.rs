//! Registration and shared extraction contracts for archive command models.

use crate::models::CommandModel;

mod ar;
mod cpio_extract;
mod creation_filters;
mod debian_package;
mod ditto;
mod extraction;
mod gtar_create;
mod member_exclusions;
mod member_selection;
mod tar;

use ar::Ar;
pub(super) use cpio_extract::with_cpio_extract;
pub(super) use creation_filters::apply_creation_filters;
use debian_package::{Dpkg, DpkgDeb};
use ditto::Ditto;
pub(super) use extraction::{
    ExtractionBase, emit_stdin_archive_extraction, emit_whole_archive_extraction,
    extraction_directory,
};
pub(crate) use extraction::{extraction_scope, note_extracted_entries};
use gtar_create::Gtar;
pub(super) use member_exclusions::excluded_names;
pub use member_selection::ArchiveReadSelection;
pub(super) use member_selection::{ArchivePattern, ArchiveSelectionDialect};
use tar::{ExtractionScope, Tar, TarDialect};

pub(super) enum ArchiveList {
    Known(String),
    Missing,
    Unknown,
}

impl ArchiveList {
    pub(super) fn text(self) -> Option<String> {
        match self {
            Self::Known(text) => Some(text),
            Self::Missing | Self::Unknown => None,
        }
    }
}

/// Text supplied by an archive control file or a stream opened in its place.
pub(super) fn archive_list(
    builder: &mut crate::builder::PlanBuilder,
    ctx: &crate::models::InvocationCtx<'_>,
    file: &crate::word::Word,
) -> ArchiveList {
    if let Some(text) = ctx.descriptor_content(file) {
        return text
            .as_literal()
            .map_or(ArchiveList::Unknown, |text| ArchiveList::Known(text.into()));
    }
    let file = match ctx.resolve_fs_word(file) {
        effinterp_proto::ResourceExpr::Concrete {
            identity: effinterp_proto::ResourceIdentity::FsPath { path },
        } => path,
        _ => match file.as_literal() {
            Some(path) => path.to_owned(),
            None => return ArchiveList::Unknown,
        },
    };
    match ctx.resolve_source_operand(builder, &file, crate::SourcePurpose::InvocationInput) {
        crate::nest::SourceResolution::Source { source, .. } => ArchiveList::Known(source),
        crate::nest::SourceResolution::Refused(crate::SourceRefusal::Unavailable(
            crate::UnavailableReason::Missing,
        )) => ArchiveList::Missing,
        _ => ArchiveList::Unknown,
    }
}

/// Native archive command models in registry order.
pub(super) fn archive_models() -> Vec<Box<dyn CommandModel>> {
    vec![
        Box::new(Tar(TarDialect::Gnu, ExtractionScope::Descendants)),
        Box::new(Tar(TarDialect::Bsd, ExtractionScope::Descendants)),
        Box::new(Gtar),
        Box::new(Ditto),
        Box::new(DpkgDeb),
        Box::new(Dpkg),
        Box::new(Ar),
    ]
}
