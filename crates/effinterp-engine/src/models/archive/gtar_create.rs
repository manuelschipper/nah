use effinterp_proto::ProvenanceRef;

use crate::builder::PlanBuilder;
use crate::models::{CommandModel, InvocationCtx};

use super::tar::{ExtractionScope, Tar, TarDialect};

/// `gtar` is GNU tar under the name it is installed by beside another tar.
/// GNU tar's option table reads it, including old-style clusters and
/// positional -C.
pub(super) struct Gtar;

impl CommandModel for Gtar {
    fn id(&self) -> &'static str {
        "gnu/gtar@v1"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["gtar"]
    }

    fn domains(&self) -> &'static [&'static str] {
        Tar(TarDialect::Gnu, ExtractionScope::Children).domains()
    }

    fn applies_under_unresolved_identity(&self, _ctx: &InvocationCtx) -> bool {
        true
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        // gtar describes an extraction's destination by the entries under it.
        Tar(TarDialect::Gnu, ExtractionScope::Children).apply(builder, ctx, model_node);
    }
}
