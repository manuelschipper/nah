//! `Remove-Item` fed the lines of a file: `Get-Content FILE | Remove-Item`,
//! where each line the pipeline carries binds `-Path`, and
//! `Remove-Item (Get-Content FILE)`, where the lines are the path argument.
//!
//! The lines are file data, judged as a file's contents are however they
//! are delivered (`xargs rm -rf < FILE`, `rm -rf $(cat FILE)`): bytes the
//! host serves name the paths removed; unread bytes leave the target
//! unresolved. The read of FILE flows into each delete either way, as the
//! value its target is taken from. Get-Content runs inside the PowerShell
//! session, so it is not another program's output.

use effinterp_proto::{CausalAssurance, Port, ProvenanceRef, ResourceExpr, ResourceIdentity};

use crate::builder::PlanBuilder;
use crate::flow::{BindEnd, Flow, FlowReason, FlowRef, FlowStage, PortBinding};
use crate::nest::{Nest, SourceResolution};

use super::cmdlet_parameters::{FILE_CMDLETS, REMOVE_ITEM, read_cmdlet_parameters};
use super::file_cmdlets::file_cmdlet;
use super::path_resolution::expand_environment_words;
use super::ps_words::{PsExpansion, PsStatement, PsWord, ps_statement_words, ps_statements};
use super::remove_item::remove_item;
use super::{Session, powershell_boundary, variable_writes};

/// `PRODUCER | SINK` where PRODUCER is `Get-Content` and SINK a `Remove-Item`
/// that binds no path of its own, so each line PRODUCER writes binds its
/// `-Path`. `None` where the two are not that shape; otherwise whether both
/// were fully read. SINK's variables are expanded, and the variables its
/// common parameters write are replaced, as for any statement; a variable
/// it cannot read leaves the removal unstated, as it does there.
#[allow(clippy::too_many_arguments)]
pub(super) fn piped_content_removal(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &mut Session,
    producer: &str,
    sink: &str,
    location: Option<&str>,
    node: ProvenanceRef,
) -> Option<bool> {
    let mut sink = ps_statement_words(sink).ok()?;
    let (remover, switches) = sink.words.split_first()?;
    if remover.quoted
        || !sink.redirections.is_empty()
        || !session.runs_cmdlet(&remover.text, "Remove-Item")
    {
        return None;
    }
    let bound = read_cmdlet_parameters(switches, &REMOVE_ITEM).ok()?;
    if bound.bound("Path") || bound.bound("LiteralPath") || bound.unbound > 0 {
        return None;
    }
    let reader = content_reader(session, producer)?;
    let expanded = expand_environment_words(builder, nest, session, false, &mut sink, node);
    let unread = sink
        .words
        .iter()
        .skip(1)
        .find(|word| super::unestablished_session_word(word));
    if let Some(word) = unread {
        super::path_resolution::refused_expansion(builder, node, &word.expansion);
    }
    let sink_read = expanded && unread.is_none();
    let switches = &sink.words[1..];
    let mut arguments = switches.to_vec();
    arguments.push(literal_word("-Path".into(), false));
    let path_at = arguments.len();
    arguments.push(literal_word(String::new(), true));
    let removal = sink_read.then_some((arguments, path_at));
    let read = remove_content_lines(builder, nest, session, reader, removal, location, node);
    // Remove-Item writes its common-parameter variables once it has run.
    let written = read_cmdlet_parameters(switches, &REMOVE_ITEM)
        .is_ok_and(|bound| variable_writes(builder, session, &bound, node));
    Some(read && sink_read && written)
}

/// `Remove-Item ... (Get-Content FILE)`: the one subexpression argument
/// binds the path parameter. `None` where the arguments are not that shape;
/// otherwise whether the removal was fully read.
pub(super) fn removal_of_content_argument(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &mut Session,
    arguments: &[PsWord],
    location: Option<&str>,
    node: ProvenanceRef,
) -> Option<bool> {
    let path_at = content_argument_index(session, arguments)?;
    let producer = &arguments[path_at];
    let reader = content_reader(session, &producer.text)?;
    let _execution_level = if producer.runs_nested_statements {
        let Some(execution_level) = crate::lang::frontend::enter_execution_level(
            builder,
            nest,
            &crate::builder::KNOWN_DOMAINS,
            Some(node),
        ) else {
            return Some(false);
        };
        Some(execution_level)
    } else {
        None
    };
    Some(remove_content_lines(
        builder,
        nest,
        session,
        reader,
        Some((arguments.to_vec(), path_at)),
        location,
        node,
    ))
}

/// The argument whose Get-Content output binds Remove-Item's path, when the
/// invocation has exactly that one subexpression.
pub(super) fn content_argument_index(session: &Session, arguments: &[PsWord]) -> Option<usize> {
    let mut subexpressions = arguments
        .iter()
        .enumerate()
        .filter(|(_, word)| word.expansion == PsExpansion::Subexpression);
    let (path_at, producer) = subexpressions.next()?;
    if subexpressions.next().is_some() {
        return None;
    }
    let bound = read_cmdlet_parameters(arguments, &REMOVE_ITEM).ok()?;
    if bound.word("Path").or_else(|| bound.word("LiteralPath")) != Some(path_at) {
        return None;
    }
    content_reader(session, &producer.text).map(|_| path_at)
}

/// The words of `producer` where it is one `Get-Content` statement: no
/// second statement, pipeline, redirection or quoted command name.
fn content_reader(session: &Session, producer: &str) -> Option<PsStatement> {
    let [(statement, false)] = &ps_statements(producer).ok()?[..] else {
        return None;
    };
    let parsed = ps_statement_words(statement).ok()?;
    let reader = parsed.words.first()?;
    (!reader.quoted
        && parsed.redirections.is_empty()
        && session.runs_cmdlet(&reader.text, "Get-Content"))
    .then_some(parsed)
}

/// Read the file the `Get-Content` statement `parsed` names and remove each
/// of its lines, as the removal's arguments with the word at its index
/// replaced by that line; one unresolved removal where the lines are not
/// established. Without a removal, only the read is stated. Returns whether
/// both were fully read.
fn remove_content_lines(
    builder: &mut PlanBuilder,
    nest: &Nest,
    session: &mut Session,
    mut parsed: PsStatement,
    removal: Option<(Vec<PsWord>, usize)>,
    location: Option<&str>,
    node: ProvenanceRef,
) -> bool {
    let file = FILE_CMDLETS
        .iter()
        .find(|file| file.cmdlet.name == "Get-Content")
        .expect("Get-Content is a file cmdlet");
    let read_start = builder.effects_len() as u32;
    let mut complete = expand_environment_words(builder, nest, session, false, &mut parsed, node);
    let mut reads = Vec::new();
    if complete {
        let read;
        (read, reads) = file_cmdlet(
            builder,
            nest,
            &parsed.words[1..],
            location,
            node,
            file,
            true,
        );
        complete &= read;
    }
    let read_end = builder.effects_len() as u32;
    // Only a plain read of one file splits into the lines it holds: -Raw,
    // -Delimiter, -TotalCount, -Tail and the other parameters change what
    // each pipeline item is.
    let plain = read_cmdlet_parameters(&parsed.words[1..], &file.cmdlet).is_ok_and(|bound| {
        file.cmdlet
            .switches
            .iter()
            .chain(file.cmdlet.values)
            .all(|name| matches!(*name, "Path" | "LiteralPath" | "Force") || !bound.bound(name))
    });
    let Some((mut arguments, path_at)) = removal else {
        return complete;
    };
    let lines = match reads[..] {
        [read] if complete && plain => served_lines(builder, nest, read),
        _ => None,
    };
    let delete_start = builder.effects_len() as u32;
    match lines {
        Some(lines) => {
            for line in lines {
                arguments[path_at] = literal_word(line, true);
                complete &= remove_item(builder, nest, session, &arguments, location, node);
            }
        }
        None => {
            arguments[path_at] = PsWord {
                expansion: PsExpansion::Unestablished,
                runs_nested_statements: false,
                ..literal_word("$_".into(), false)
            };
            complete &= remove_item(builder, nest, session, &arguments, location, node);
            if reads.is_empty() {
                powershell_boundary(
                    builder,
                    node,
                    "PowerShell Get-Content feeding Remove-Item reads no file the grammar names",
                );
            }
        }
    }
    let delete_end = builder.effects_len() as u32;
    content_flows_into_deletes(
        builder,
        read_start..read_end,
        delete_start..delete_end,
        node,
    );
    complete
}

/// The lines of the file the read at slot `read` names, as Get-Content
/// writes them one pipeline item each, where the host serves its bytes.
/// An empty line binds no path (PowerShell refuses an empty `-Path`).
fn served_lines(builder: &PlanBuilder, nest: &Nest, read: u32) -> Option<Vec<String>> {
    let ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path },
    } = &builder.effects().get(read as usize)?.resource
    else {
        return None;
    };
    let SourceResolution::Source { source, .. } =
        nest.resolve_data_file(builder, path, crate::SourceNamespace::Host)
    else {
        return None;
    };
    (!source.contains('\0')).then(|| {
        source
            .lines()
            .map(|line| line.strip_suffix('\r').unwrap_or(line))
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect()
    })
}

/// State the content the reads in `reads` take as the value each delete in
/// `deletes` removes: the reads write it to the session's output, and the
/// removal takes its path from there.
fn content_flows_into_deletes(
    builder: &mut PlanBuilder,
    reads: std::ops::Range<u32>,
    deletes: std::ops::Range<u32>,
    node: ProvenanceRef,
) {
    let deleted = deletes
        .clone()
        .filter(|effect| builder.effect_operation(*effect as usize) == Some("filesystem.delete"))
        .collect::<Vec<_>>();
    let read = reads
        .clone()
        .filter(|effect| builder.effect_operation(*effect as usize) == Some("filesystem.read"))
        .collect::<Vec<_>>();
    let (Some(first_read), Some(first_delete)) = (read.first(), deleted.first()) else {
        return;
    };
    let producer_execution = builder.effect_execution(*first_read as usize);
    let consumer_execution = builder.effect_execution(*first_delete as usize);
    let producer = builder.pending_flow_stage(FlowStage {
        execution: producer_execution,
        effects: reads.collect(),
        bindings: read
            .iter()
            .map(|effect| PortBinding {
                assurance: CausalAssurance::Exact,
                from: BindEnd::Effect(*effect),
                to: BindEnd::Port(Port::Stdout),
            })
            .collect(),
        provenance: vec![node],
    });
    let consumer = builder.pending_flow_stage(FlowStage {
        execution: consumer_execution,
        effects: deletes.collect(),
        bindings: deleted
            .iter()
            .map(|effect| PortBinding {
                assurance: CausalAssurance::Conservative,
                from: BindEnd::Port(Port::Stdin),
                to: BindEnd::Effect(*effect),
            })
            .collect(),
        provenance: vec![node],
    });
    builder.pending_flow_edge(Flow {
        assurance: CausalAssurance::Exact,
        from: FlowRef {
            stage: producer as u32,
            port: Port::Stdout,
        },
        to: FlowRef {
            stage: consumer as u32,
            port: Port::Stdin,
        },
        reason: FlowReason::new("data_flow"),
        provenance: Vec::new(),
    });
}

/// A word whose text is its value; `quoted` keeps it from naming a parameter.
fn literal_word(text: String, quoted: bool) -> PsWord {
    let source_len = text.len();
    PsWord {
        text,
        quoted,
        leading_quote: quoted,
        expandable: false,
        elements: Vec::new(),
        expansion: PsExpansion::Text,
        runs_nested_statements: false,
        environment_reads: Vec::new(),
        environment_value_ranges: Vec::new(),
        source_value_producers: Vec::new(),
        source_range: 0..source_len,
        entries: Vec::new(),
    }
}
