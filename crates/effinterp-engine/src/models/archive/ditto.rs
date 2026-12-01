use effinterp_proto::{AttrValue, BoundaryClass, BoundaryReason, ProvenanceRef};

use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, scan_with_value_indices};
use crate::models::common::{
    boundary, fs_full_no_spawn, operand_effect, program_input_attrs, program_output_attrs,
};
use crate::models::{CommandModel, InvocationCtx};

use super::extraction::emit_whole_archive_extraction;

/// Ditto copies source contents, creates an archive, or extracts archives.
pub(super) struct Ditto;

impl CommandModel for Ditto {
    fn id(&self) -> &'static str {
        "apple/ditto@v1"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["ditto"]
    }

    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let mut modeled = false;
        let scanned = scan_with_value_indices(
            ctx.argv,
            &FlagSpec {
                value_flags: &[
                    "--arch",
                    "--bom",
                    "--zlibCompressionLevel",
                    "--keepBinariesList",
                    "--keepBinariesPattern",
                    "--lang",
                    "--outBom",
                    "--option",
                ],
                known_flags: &[
                    "-c",
                    "-x",
                    "-k",
                    "-z",
                    "-j",
                    "-v",
                    "-V",
                    "-h",
                    "--help",
                    "--keepParent",
                ],
                allow_abbreviation: false,
            },
            true,
        );
        if scanned.flags.iter().any(|flag| {
            matches!(flag.name, "-h" | "--help")
                && ctx.argv[flag.index as usize].as_literal() == Some(flag.name)
        }) {
            return;
        }
        if let Some(((index, destination), sources)) = scanned.operands.split_last()
            && !sources.is_empty()
        {
            let extracting = scanned.has(&["-x"]);
            let creating = !extracting && scanned.has(&["-c"]);
            let archive = if creating {
                operand_effect(
                    builder,
                    ctx,
                    model_node,
                    *index,
                    destination,
                    "filesystem.write",
                    program_output_attrs(),
                )
            } else {
                None
            };
            for (source_index, source) in sources {
                if extracting {
                    emit_whole_archive_extraction(
                        builder,
                        ctx,
                        model_node,
                        (*source_index, source),
                        (*index, destination),
                        scanned.has(&["-k"]),
                        Default::default(),
                    );
                } else {
                    let mut attrs = program_input_attrs();
                    attrs.insert("recursive".into(), AttrValue::Bool(true));
                    if !creating {
                        attrs.insert("copies_source_contents".into(), AttrValue::Bool(true));
                    }
                    let read = operand_effect(
                        builder,
                        ctx,
                        model_node,
                        *source_index,
                        source,
                        "filesystem.read",
                        attrs,
                    );
                    let write = if creating {
                        archive
                    } else {
                        let mut attrs = program_output_attrs();
                        attrs.insert("recursive".into(), AttrValue::Bool(true));
                        operand_effect(
                            builder,
                            ctx,
                            model_node,
                            *index,
                            destination,
                            "filesystem.write",
                            attrs,
                        )
                    };
                    if let (Some(read), Some(write)) = (read, write) {
                        builder.transfer_binding(crate::resource_transfer::TransferBinding::new(
                            read, write,
                        ));
                    }
                }
            }
            modeled = true;
        }
        if modeled {
            fs_full_no_spawn(builder);
        }
        if !modeled
            || !scanned.unknown_flags.is_empty()
            || scanned
                .flags
                .iter()
                .any(|flag| flag.value_index.is_some() && flag.name != "--arch")
        {
            if !scanned.unknown_flags.is_empty() {
                builder.argument_rejection(model_node, "ditto may reject these arguments");
            }
            boundary(
                builder,
                model_node,
                BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                BoundaryClass::Unmodeled,
                self.domains(),
                "unmodeled ditto arguments",
            );
        }
    }
}
