//! PowerShell cmdlets whose whole effect is one filesystem access to each
//! path they bind (`Get-Content`, `Set-Content`, `Out-File`), `New-Item`, and
//! `Compress-Archive`, which reads trees into one archive file.

use effinterp_proto::ProvenanceRef;

use crate::builder::PlanBuilder;
use crate::nest::Nest;
use crate::resource_transfer::TransferBinding;

use super::cmdlet_parameters::{
    COMPRESS_ARCHIVE, FileCmdlet, NEW_ITEM, PsBoundParameters, bind_cmdlet_parameters,
};
use super::path_resolution::{
    binds_single_path, expanded_path_word, filesystem_effect, resolved_path, resolved_word_path,
};
use super::powershell_boundary;
use super::ps_words::PsWord;

/// A cmdlet whose whole effect is one access to each path it binds, and the
/// effect slots it recorded. A `disclosed` Get-Content exposes the contents
/// through its output or the command argument that receives it.
pub(super) fn file_cmdlet(
    builder: &mut PlanBuilder,
    nest: &Nest,
    arguments: &[PsWord],
    location: Option<&str>,
    node: ProvenanceRef,
    file: &FileCmdlet,
    disclosed: bool,
) -> (bool, Vec<u32>) {
    let cmdlet = &file.cmdlet;
    let bound = match bind_cmdlet_parameters(builder, node, arguments, cmdlet) {
        Ok(bound) => bound,
        Err(detail) => {
            powershell_boundary(builder, node, detail);
            return (false, Vec::new());
        }
    };
    let path_parameter = cmdlet.positions[0];
    let (paths, wildcards) = match bound.paths(path_parameter) {
        Ok(Some(paths)) => paths,
        Ok(None) => {
            powershell_boundary(
                builder,
                node,
                &format!("PowerShell {} has no literal path", cmdlet.name),
            );
            return (false, Vec::new());
        }
        Err(detail) => {
            powershell_boundary(builder, node, detail);
            return (false, Vec::new());
        }
    };
    let Ok(path_word) = expanded_path_word(builder, node, arguments, &bound, path_parameter, false)
    else {
        return (false, Vec::new());
    };
    if bound.switch("WhatIf") {
        return (bound.complete(builder, node, cmdlet.name), Vec::new());
    }
    let mut complete =
        bound.complete(builder, node, cmdlet.name) & binds_single_path(builder, node, paths);
    let mut attributes = crate::models::common::Attrs::new();
    if cmdlet.name.eq_ignore_ascii_case("Add-Content") || bound.switch("Append") {
        attributes.insert("append".into(), effinterp_proto::AttrValue::Bool(true));
    }
    // Get-Content writes the file's contents to its output.
    if file.operation == "filesystem.read" && disclosed {
        attributes.extend(crate::models::common::program_output_attrs());
    }
    // Out-File's -FilePath names one file; it does not expand wildcards.
    let wildcards = wildcards && path_parameter == "Path";
    let mut slots = Vec::new();
    for path in paths {
        let Some(resource) = resolved_word_path(
            builder,
            nest,
            path_word,
            path,
            wildcards,
            location,
            node,
            cmdlet.name,
        ) else {
            complete = false;
            continue;
        };
        slots.extend(filesystem_effect(
            builder,
            file.operation,
            resource,
            attributes.clone(),
            node,
            file.model,
        ));
    }
    if let Some(content) = written_value_text(&bound, arguments, nest.path_platform) {
        let append = attributes.contains_key("append");
        // The text is the request's own only where the statement is: an
        // observed script on disk spells text its author wrote.
        let spelled = builder.source_from_subject(Some(node));
        for &slot in &slots {
            builder.predict_written_content(
                slot,
                content.as_bytes(),
                append,
                spelled,
                |resource, path| nest.source_mutation_may_alias(resource, path),
            );
        }
    }
    (complete, slots)
}

/// The text `Set-Content` or `Add-Content` writes from the literal values its
/// `-Value` binds, written apart or attached as `-Value:TEXT`: each value
/// followed by the platform's newline, or the values joined with nothing
/// under `-NoNewline` (about Set-Content). It is
/// stated only where those are the bytes on disk: no `-Encoding` or
/// `-AsByteStream` changes them, no `-Stream` sends them to an alternate data
/// stream, no value expands a variable, and every value is ASCII, which
/// Windows PowerShell's ANSI default and PowerShell 7's UTF-8 default write
/// alike. Unsupported: values a pipeline supplies.
fn written_value_text(
    bound: &PsBoundParameters,
    arguments: &[PsWord],
    platform: effinterp_proto::PathPlatform,
) -> Option<String> {
    let values = bound.values("Value")?;
    let expandable = bound
        .value_word("Value")
        .and_then(|index| arguments.get(index))
        .is_none_or(|word| word.expandable);
    if expandable
        || ["Encoding", "Stream"]
            .into_iter()
            .any(|parameter| bound.bound(parameter))
        || bound.switch("AsByteStream")
        || values
            .iter()
            .any(|value| !value.is_ascii() || value.contains('\0'))
    {
        return None;
    }
    let separator = match (bound.switch("NoNewline"), platform) {
        (true, _) => "",
        (false, effinterp_proto::PathPlatform::Windows) => "\r\n",
        (false, _) => "\n",
    };
    Some(
        values
            .iter()
            .map(|value| format!("{value}{separator}"))
            .collect(),
    )
}

/// `New-Item -ItemType HardLink` gives the target's file a second name, so
/// writing through the created entry changes the target.
pub(super) fn new_item(
    builder: &mut PlanBuilder,
    nest: &Nest,
    arguments: &[PsWord],
    location: Option<&str>,
    node: ProvenanceRef,
) -> bool {
    let bound = match bind_cmdlet_parameters(builder, node, arguments, &NEW_ITEM) {
        Ok(bound) => bound,
        Err(detail) => {
            powershell_boundary(builder, node, detail);
            return false;
        }
    };
    let hard_link =
        matches!(bound.value("ItemType"), Ok(Some(kind)) if kind.eq_ignore_ascii_case("HardLink"));
    // -Target is an alias of -Value.
    let target = match (bound.value("Target"), bound.value("Value")) {
        (Ok(Some(target)), Ok(None)) | (Ok(None), Ok(Some(target))) => Some(target),
        _ => None,
    };
    // -Name puts the link below -Path, a placement this grammar does not join.
    let (Some(target), Ok(Some(link)), true, false) =
        (target, bound.value("Path"), hard_link, bound.bound("Name"))
    else {
        powershell_boundary(
            builder,
            node,
            "PowerShell New-Item is outside the modeled hard-link grammar",
        );
        return false;
    };
    if bound.switch("WhatIf") {
        return bound.complete(builder, node, "New-Item");
    }
    let complete = bound.complete(builder, node, "New-Item");
    let (Some(target), Some(link)) = (
        resolved_path(builder, nest, target, false, location, node, "New-Item"),
        resolved_path(builder, nest, link, false, location, node, "New-Item"),
    ) else {
        return false;
    };
    let source = filesystem_effect(
        builder,
        "filesystem.read",
        target,
        [("metadata".into(), effinterp_proto::AttrValue::Bool(true))].into(),
        node,
        "powershell/new-item-hardlink@v1",
    );
    let created = filesystem_effect(
        builder,
        "filesystem.create",
        link,
        [("symlink".into(), effinterp_proto::AttrValue::Bool(false))].into(),
        node,
        "powershell/new-item-hardlink@v1",
    );
    if let (Some(source), Some(created)) = (source, created) {
        builder.transfer_binding(TransferBinding::exact(source, created));
    }
    complete
}

/// `Compress-Archive -Path SRC -DestinationPath OUT` reads each item SRC
/// names, every file below a directory included, and writes them into the
/// zip archive OUT, to which the cmdlet adds `.zip` where the name has no
/// extension (about Compress-Archive). It reads a link's target, not the
/// link, so a link below SRC brings in what it leads to: each read follows
/// links. `-Update` adds to an archive OUT already holds.
pub(super) fn compress_archive(
    builder: &mut PlanBuilder,
    nest: &Nest,
    arguments: &[PsWord],
    location: Option<&str>,
    node: ProvenanceRef,
) -> bool {
    let bound = match bind_cmdlet_parameters(builder, node, arguments, &COMPRESS_ARCHIVE) {
        Ok(bound) => bound,
        Err(detail) => {
            powershell_boundary(builder, node, detail);
            return false;
        }
    };
    let (Ok(Some((sources, wildcards))), Ok(Some(destination))) =
        (bound.paths("Path"), bound.value("DestinationPath"))
    else {
        powershell_boundary(
            builder,
            node,
            "PowerShell Compress-Archive does not name its sources and one destination",
        );
        return false;
    };
    if bound.switch("WhatIf") {
        return bound.complete(builder, node, "Compress-Archive");
    }
    let complete = bound.complete(builder, node, "Compress-Archive");
    let named = destination
        .rsplit(['\\', '/'])
        .next()
        .is_some_and(|name| name.contains('.'));
    let destination = if named {
        destination.to_string()
    } else {
        format!("{destination}.zip")
    };
    let Some(archive) = resolved_path(
        builder,
        nest,
        &destination,
        false,
        location,
        node,
        "Compress-Archive",
    ) else {
        return false;
    };
    let model = "powershell/compress-archive@v1";
    let mut written = crate::models::common::program_output_attrs();
    if bound.switch("Update") {
        written.insert("append".into(), effinterp_proto::AttrValue::Bool(true));
    }
    let Some(archive) =
        filesystem_effect(builder, "filesystem.write", archive, written, node, model)
    else {
        return complete;
    };
    let mut read_all = complete;
    for source in sources {
        let Some(resource) = resolved_path(
            builder,
            nest,
            source,
            wildcards,
            location,
            node,
            "Compress-Archive",
        ) else {
            read_all = false;
            continue;
        };
        let attributes = [
            (
                "access_purpose".to_string(),
                effinterp_proto::AttrValue::String("program_input".into()),
            ),
            (
                "follow_links".to_string(),
                effinterp_proto::AttrValue::Bool(true),
            ),
            (
                "recursive".to_string(),
                effinterp_proto::AttrValue::Bool(true),
            ),
        ]
        .into();
        if let Some(read) = filesystem_effect(
            builder,
            "filesystem.read",
            resource,
            attributes,
            node,
            model,
        ) {
            use crate::flow::{BindEnd, FlowStage, PortBinding};
            builder.flow_stage(FlowStage {
                execution: Some(builder.current_execution()),
                effects: vec![read, archive],
                bindings: vec![PortBinding {
                    assurance: effinterp_proto::CausalAssurance::Exact,
                    from: BindEnd::Effect(read),
                    to: BindEnd::Effect(archive),
                }],
                provenance: vec![node],
            });
        }
    }
    read_all
}
