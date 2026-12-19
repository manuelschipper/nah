//! Registration for the system-utility models and dispatch for the shared
//! ZIP and gzip model. Plan checks live in the `sysutil_models` engine suite.

mod file_attributes;
mod filesystem_mounts;
mod gzip_transforms;
mod icacls;
mod macos_chmod_acl;
pub(crate) mod process_signals;
mod takeown;
mod unzip_extraction;
mod zip_creation;

use effinterp_proto::ProvenanceRef;

use super::find::Find;
use crate::builder::PlanBuilder;
use crate::models::common::{Attrs, fs_full_no_spawn};
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;

pub(super) use macos_chmod_acl::with_macos_chmod_acl;

pub(super) fn sysutils_models() -> Vec<Box<dyn CommandModel>> {
    vec![
        Box::new(Find),
        Box::new(process_signals::ProcessSignals),
        Box::new(filesystem_mounts::FilesystemMounts),
        Box::new(ZipAndGzip),
        Box::new(file_attributes::FileAttributes),
        Box::new(icacls::Icacls),
        Box::new(takeown::Takeown),
    ]
}

/// One registry model ID covers ZIP archives and gzip streams.
struct ZipAndGzip;

impl CommandModel for ZipAndGzip {
    fn domains(&self) -> &'static [&'static str] {
        &["environment", "filesystem", "process"]
    }

    fn id(&self) -> &'static str {
        "archive/zip@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["zip", "unzip", "gzip", "gunzip", "zcat", "gzcat"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let cmd = ctx.argv[0]
            .as_literal()
            .and_then(|name| name.rsplit('/').next())
            .unwrap_or("");
        match cmd {
            "unzip" => self.plan_unzip_extraction(builder, ctx, model_node),
            "zip" => self.plan_zip_creation(builder, ctx, model_node),
            _ => self.plan_gzip_transform(builder, ctx, model_node, cmd == "gunzip"),
        }
        fs_full_no_spawn(builder);
    }
}

/// Connects file reads to file writes in the ZIP and gzip models.
fn bind_file_read_to_write(
    builder: &mut PlanBuilder,
    model_node: ProvenanceRef,
    read: u32,
    write: u32,
    exact: bool,
) {
    use crate::flow::{BindEnd, FlowStage, PortBinding};

    builder.flow_stage(FlowStage {
        execution: Some(builder.current_execution()),
        effects: vec![read, write],
        bindings: vec![PortBinding {
            assurance: if exact {
                effinterp_proto::CausalAssurance::Exact
            } else {
                effinterp_proto::CausalAssurance::Conservative
            },
            from: BindEnd::Effect(read),
            to: BindEnd::Effect(write),
        }],
        provenance: vec![model_node],
    });
}

/// A metadata request whose stated change applies to the entry `operand` names.
fn exact_metadata_effect(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    index: u32,
    operand: &Word,
    attributes: Attrs,
) {
    let arg = crate::models::common::fs_arg_node(builder, ctx, index, operand);
    builder.effect(effinterp_proto::Effect {
        request_assurance: effinterp_proto::RequestAssurance::Exact,
        id: Default::default(),
        operation: effinterp_proto::Operation::new("filesystem.metadata"),
        resource: ctx.resolve_fs_word(operand),
        attributes,
        modality: effinterp_proto::Modality::May,
        realm: effinterp_proto::ExecutionRealm::Host,
        condition: None,
        execution: effinterp_proto::ExecutionNodeRef(0),
        provenance: vec![arg, model_node],
    });
}
