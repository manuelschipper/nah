use effinterp_proto::{AttrValue, ObservationOutcome, PathKind, ProvenanceRef};

use crate::builder::PlanBuilder;
use crate::models::common::{concrete_fs_path, emit_unnamed_download_from_write};
use crate::models::{CommandModel, InvocationCtx, ModelCausalBinding};
use crate::word::Word;

/// Axel's default filename may depend on the response, FTP expansion or
/// existing files. An explicit directory is still a remote-selected name.
pub(in crate::models) fn with_axel_downloads(
    owner: Box<dyn CommandModel>,
) -> Box<dyn CommandModel> {
    Box::new(AxelDownloads { owner })
}

struct AxelDownloads {
    owner: Box<dyn CommandModel>,
}

impl CommandModel for AxelDownloads {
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

    fn causal_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        self.owner.causal_bindings(argv)
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
        let start = builder.effects_len();
        self.owner.apply(builder, ctx, node);
        let Some(download) = (start..builder.effects_len())
            .find(|&index| builder.effect_operation(index) == Some("network.download"))
        else {
            return;
        };
        let Some(write) = builder
            .effects_since(start)
            .iter()
            .find(|effect| effect.operation.as_str() == "filesystem.write")
            .cloned()
        else {
            return;
        };
        let directory = if write.attributes.get("axel_explicit_output")
            == Some(&AttrValue::Bool(true))
        {
            let Some(path) = concrete_fs_path(&write.resource) else {
                return;
            };
            if !matches!(builder.budget().observe_path(&path),
                ObservationOutcome::Path(fact) if fact.kind == PathKind::Directory
                    || fact.followed.known().is_some_and(|target| target.kind.known() == Some(&PathKind::Directory)))
            {
                return;
            }
            Word::literal(path)
        } else {
            Word::literal(".")
        };
        emit_unnamed_download_from_write(builder, ctx, download, write, &directory, false);
    }
}
