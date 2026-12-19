//! Explicit source-to-destination pairing for modeled transfers.
//!
//! A transfer (copy, rename, move, upload, download, sync, archive
//! create/extract) produces one source-side interaction and one
//! destination-side interaction. Which pair belongs together is known only
//! while the model or language API is being lowered, so every emitter records
//! it here instead of leaving a consumer to guess from adjacent effects,
//! matching path strings, or a shared source span.
//!
//! [`crate::flow::build_causality`] turns the recorded pairs into
//! `CausalReason::ResourceTransfer` edges once effect identity is final.
//!
//! Unsupported: inferring a transfer pairing after the fact. An operation that
//! records no binding contributes no transfer edge, and no heuristic recovers
//! one.

use serde::{Deserialize, Serialize};

use effinterp_proto::{
    AttrValue, CausalAssurance, Condition, Effect, ExecutionNode, ExecutionNodeRef, Fact, PathKind,
    ProvenanceKind, ProvenanceNode, ProvenanceRef, ResourceExpr, Subject,
};

/// One directed transfer pairing between two effect slots of the same effect
/// list: `source` is the source-side interaction's slot and `destination` the
/// destination-side interaction's slot.
///
/// Slots index the effect list that owns the binding — a
/// [`crate::PlanBuilder`]'s effects while analyzing, a [`crate::Summary`]'s
/// `effects` while a callable is summarized, or a
/// [`crate::ModuleSummary`]'s `module_effects` — so a binding survives
/// argument substitution and replay without re-deriving the pairing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferBinding {
    pub source: u32,
    pub destination: u32,
    pub assurance: CausalAssurance,
}

impl Default for TransferBinding {
    fn default() -> Self {
        Self::new(0, 0)
    }
}

impl TransferBinding {
    pub fn new(source: u32, destination: u32) -> Self {
        Self {
            source,
            destination,
            assurance: CausalAssurance::Conservative,
        }
    }

    pub fn exact(source: u32, destination: u32) -> Self {
        Self {
            source,
            destination,
            assurance: CausalAssurance::Exact,
        }
    }

    /// Shift both slots by a base offset, for a binding whose effects were
    /// appended to a longer list.
    pub fn shifted(self, base: u32) -> Self {
        Self {
            source: self.source + base,
            destination: self.destination + base,
            assurance: self.assurance,
        }
    }
}

/// Pair every recorded source slot with every recorded destination slot of one
/// operation. Emitters that resolve a side to several endpoint effects (a
/// bounded scope written as alternatives, an archive's selected inputs) use
/// this so multiple operands keep their own pairing instead of one collapsed
/// edge; operands that pair one-to-one call [`TransferBinding::new`] directly
/// rather than forming a Cartesian product across unrelated operands.
pub(crate) fn pair_slots(
    sources: &[Option<u32>],
    destinations: &[Option<u32>],
) -> Vec<TransferBinding> {
    let mut bindings = Vec::new();
    for source in sources.iter().flatten() {
        for destination in destinations.iter().flatten() {
            bindings.push(TransferBinding::new(*source, *destination));
        }
    }
    bindings
}

/// What `effect`, the link creation at slot `effect_index` as the caller reads
/// it, left at its name.
///
/// A symbolic link records the target's spelling, resolved in the directory
/// that owns the link. The `ln` model supplies its literal operand directly;
/// another hard-link model can bind the same inode with an exact
/// source-to-create transfer, without depending on its execution subject.
/// Either way a content access through the new name reaches the file the
/// invocation's own evidence names — the host's initial snapshot predates the
/// link and cannot. The caller picks which change decides the name.
///
/// `None` for a change that is not a link creation: a delete, rename or
/// other creation replaces whatever a link established. The name is
/// `Some(None)` for a symbolic link whose target no literal `ln` operand
/// states: the plan made a link there, to somewhere it cannot name.
/// `entry_named` names the `ln` destination as the effect at the given index
/// names its entry, from what the host and the effects before it establish.
/// The caller may supply the recorded effect or the same creation named at
/// another place it may have landed. `creator_effect` keeps the entry in the
/// realm where the command ran when `effect` is its projected host landing.
pub(crate) fn created_alias_identity_of(
    effect: &Effect,
    creator_effect: &Effect,
    effects: &[Effect],
    creator_execution: Option<&ExecutionNode>,
    transfer_bindings: &[TransferBinding],
    effect_index: usize,
    entry_named: &dyn Fn(&ResourceExpr, usize) -> Option<ResourceExpr>,
) -> Option<(Option<ResourceExpr>, Vec<ProvenanceRef>)> {
    if effect.operation.as_str() != "filesystem.create" {
        return None;
    }
    let symbolic = effect.attributes.get("symlink") == Some(&AttrValue::Bool(true));
    let stated_target = creator_execution.and_then(|execution| {
        created_link_target(creator_effect, execution, &|spelled| {
            entry_named(spelled, effect_index)
        })
    });
    let target = if symbolic {
        let Some(target) = stated_target else {
            return Some((None, effect.provenance.clone()));
        };
        target
    } else if let Some(target) = stated_target {
        target
    } else {
        let bindings = transfer_bindings
            .iter()
            .filter(|binding| binding.destination as usize == effect_index)
            .collect::<Vec<_>>();
        let [binding] = bindings.as_slice() else {
            return None;
        };
        if binding.assurance != CausalAssurance::Exact {
            return None;
        }
        let source = effects.get(binding.source as usize)?;
        if source.operation.as_str() != "filesystem.read"
            || source.attributes.get("metadata") != Some(&AttrValue::Bool(true))
            || source.execution != effect.execution
            || source.realm != effect.realm
            || source.condition != effect.condition
            || !matches!(
                source.resource,
                ResourceExpr::Concrete {
                    identity: effinterp_proto::ResourceIdentity::FsPath { .. }
                }
            )
        {
            return None;
        }
        source.resource.clone()
    };
    Some((Some(target), effect.provenance.clone()))
}

/// The pre-move identity carried to a destination by one exact rename.
///
/// A destination write is enough to establish new stored bytes, but not their
/// prior identity. That identity is available only when the same modeled move
/// observed its source before deleting it, paired only that deletion to this
/// write, and the later use runs only after the move succeeded. The retained
/// observation is initial-state evidence for the source; asking the host about
/// either name after the rename would instead describe the wrong filesystem
/// state. Return the destination effect's slot so the caller can distinguish
/// a write of that entry from a placement inside a directory.
pub(crate) fn moved_content_identity(
    effects: &[Effect],
    executions: &[ExecutionNode],
    transfer_bindings: &[TransferBinding],
    provenance: &[ProvenanceNode],
    destination: &ResourceExpr,
    current_execution: ExecutionNodeRef,
    current_condition: Option<&Condition>,
) -> Option<(u32, ResourceExpr, Vec<ProvenanceRef>)> {
    let (destination_index, destination_effect) =
        effects.iter().enumerate().rev().find(|(_, effect)| {
            &effect.resource == destination && changes_stored_identity(effect)
        })?;
    if destination_effect.operation.as_str() != "filesystem.write" {
        return None;
    }
    let bindings = transfer_bindings
        .iter()
        .filter(|binding| binding.destination as usize == destination_index)
        .collect::<Vec<_>>();
    let [binding] = bindings.as_slice() else {
        return None;
    };
    let source_index = binding.source as usize;
    let source = effects.get(source_index)?;
    if source.operation.as_str() != "filesystem.delete"
        || source.request_assurance != effinterp_proto::RequestAssurance::Exact
        || source.execution != destination_effect.execution
        || source.realm != destination_effect.realm
        || source.condition != destination_effect.condition
    {
        return None;
    }
    let move_effect = effects[..=source_index].iter().rev().find(|effect| {
        effect.operation.as_str() == "filesystem.move"
            && effect.request_assurance == effinterp_proto::RequestAssurance::Exact
            && effect.resource == source.resource
            && effect.execution == source.execution
            && effect.realm == source.realm
            && effect.condition == source.condition
            && effect.provenance == source.provenance
    })?;
    let same_execution = current_execution == source.execution;
    let follows_success = executions
        .get(source.execution.0 as usize)
        .and_then(|execution| execution.source_span)
        .is_some_and(|span| condition_requires_short_circuit_success(current_condition, span));
    if !same_execution && !follows_success {
        return None;
    }

    let source_read = effects[..source_index].iter().rev().find(|effect| {
        effect.operation.as_str() == "filesystem.read"
            && effect.resource == source.resource
            && effect.attributes.get("access_purpose")
                == Some(&AttrValue::String("program_input".into()))
            && effect.execution == source.execution
            && effect.realm == source.realm
            && effect.condition == source.condition
            && source
                .provenance
                .iter()
                .all(|reference| effect.provenance.contains(reference))
    })?;
    let observation = source_read.provenance.iter().rev().find(|reference| {
        matches!(
            provenance.get(reference.0 as usize).map(|node| &node.kind),
            Some(ProvenanceKind::HostObservation { .. })
        )
    })?;
    let ProvenanceKind::HostObservation {
        outcome: effinterp_proto::ObservationOutcome::Path(fact),
        ..
    } = &provenance.get(observation.0 as usize)?.kind
    else {
        return None;
    };
    if fact.kind == PathKind::Fifo
        || matches!(&fact.followed, Fact::Known(target) if target.kind == Fact::Known(PathKind::Fifo))
    {
        return None;
    }
    let identity = match &fact.followed {
        Fact::Known(target) => target.path.as_str(),
        Fact::Unavailable(_) if fact.kind != PathKind::Symlink => fact.entry.as_str(),
        Fact::Unavailable(_) => return None,
    };
    let ResourceExpr::Concrete {
        identity: effinterp_proto::ResourceIdentity::FsPath { path },
    } = &source_read.resource
    else {
        return None;
    };
    if path != identity {
        return None;
    }

    let mut evidence = source_read.provenance.clone();
    evidence.extend(move_effect.provenance.iter().copied());
    evidence.extend(source.provenance.iter().copied());
    evidence.extend(destination_effect.provenance.iter().copied());
    evidence.sort();
    evidence.dedup();
    Some((binding.destination, source_read.resource.clone(), evidence))
}

/// Whether `effect` changes which entry stands at its name: a creation,
/// removal, rename or content write (not a metadata write).
pub(crate) fn changes_stored_identity(effect: &Effect) -> bool {
    matches!(
        effect.operation.as_str(),
        "filesystem.create" | "filesystem.delete" | "filesystem.move"
    ) || effect.operation.as_str() == "filesystem.write"
        && effect.attributes.get("metadata") != Some(&AttrValue::Bool(true))
}

pub(crate) fn condition_requires_short_circuit_success(
    condition: Option<&Condition>,
    span: effinterp_proto::ByteSpan,
) -> bool {
    match condition {
        Some(Condition::Atom { atom }) => {
            atom.origin.kind == effinterp_proto::ConditionKind::ShortCircuit
                && atom.origin.span == span
                && atom.polarity == Some(true)
        }
        Some(Condition::All { conditions }) => conditions
            .iter()
            .any(|condition| condition_requires_short_circuit_success(Some(condition), span)),
        Some(Condition::Any { conditions }) => {
            !conditions.is_empty()
                && conditions.iter().all(|condition| {
                    condition_requires_short_circuit_success(Some(condition), span)
                })
        }
        Some(Condition::Widened) | None => false,
    }
}

/// The source link and trailing path selected by an exact Info-ZIP
/// create/extract pair. `zip -y` stores a symbolic link instead of following
/// it; the caller still has to establish that the selected source is a link.
pub(crate) fn archived_symlink_source(
    effects: &[Effect],
    executions: &[ExecutionNode],
    extracted: &ResourceExpr,
) -> Option<(ResourceExpr, String, Vec<ProvenanceRef>)> {
    let ResourceExpr::Concrete {
        identity: effinterp_proto::ResourceIdentity::FsPath { path: extracted },
    } = extracted
    else {
        return None;
    };
    for (unzip_index, unzip_effect) in effects.iter().enumerate().rev() {
        if unzip_effect.operation.as_str() != "process.exec" {
            continue;
        }
        let unzip = executions.get(unzip_effect.execution.0 as usize)?;
        let Subject::Exec { argv, .. } = &unzip.subject else {
            continue;
        };
        let [program, archive, option, destination] = argv.as_slice() else {
            continue;
        };
        if program.rsplit('/').next() != Some("unzip") || option != "-d" {
            continue;
        }
        let archive = crate::paths::resolve_fs_path_with_cwd(archive, unzip.cwd.clone());
        let ResourceExpr::Concrete {
            identity: effinterp_proto::ResourceIdentity::FsPath { path: destination },
        } = crate::paths::resolve_fs_path_with_cwd(destination, unzip.cwd.clone())
        else {
            continue;
        };
        let Some(member) = extracted
            .strip_prefix(&destination)
            .and_then(|suffix| suffix.strip_prefix('/'))
        else {
            continue;
        };
        for zip_effect in effects[..unzip_index].iter().rev() {
            if zip_effect.operation.as_str() != "process.exec" {
                continue;
            }
            let zip = executions.get(zip_effect.execution.0 as usize)?;
            let Subject::Exec { argv, .. } = &zip.subject else {
                continue;
            };
            let [program, option, zip_archive, source] = argv.as_slice() else {
                continue;
            };
            if program.rsplit('/').next() != Some("zip")
                || !matches!(option.as_str(), "-y" | "--symlinks")
                || crate::paths::resolve_fs_path_with_cwd(zip_archive, zip.cwd.clone()) != archive
            {
                continue;
            }
            let source = crate::paths::resolve_fs_path_with_cwd(source, zip.cwd.clone());
            let ResourceExpr::Concrete {
                identity: effinterp_proto::ResourceIdentity::FsPath { path: source_path },
            } = &source
            else {
                continue;
            };
            let stored = source_path.trim_start_matches('/');
            let Some(suffix) = member
                .strip_prefix(stored)
                .and_then(|suffix| suffix.strip_prefix('/'))
            else {
                continue;
            };
            let mut provenance = zip_effect.provenance.clone();
            provenance.extend(unzip_effect.provenance.iter().copied());
            return Some((source, suffix.to_string(), provenance));
        }
    }
    None
}

/// The source named by a link creation with literal source and destination.
/// A relative symlink source is resolved from the destination directory. An
/// empty source names nothing: `ln` fails on it.
pub fn created_link_target(
    effect: &Effect,
    execution: &ExecutionNode,
    entry_named: &dyn Fn(&ResourceExpr) -> Option<ResourceExpr>,
) -> Option<ResourceExpr> {
    if effect.operation.as_str() != "filesystem.create" {
        return None;
    }
    let Subject::Exec { argv, .. } = &execution.subject else {
        return None;
    };
    literal_link_target(
        argv,
        execution.cwd.as_ref(),
        &effect.resource,
        effect.attributes.get("symlink") == Some(&AttrValue::Bool(true)),
        true,
        entry_named,
        |target, _| !target.is_empty(),
    )
    .map(|(target, _)| target)
}

/// What the link `effect` made by a literal `ln` names, spelled from the
/// root before its `..` components collapse: a symbolic link's stored text
/// in the folder holding the link (`/w/p/../t.tar.gz` for `ln -s
/// ../t.tar.gz t.tar.gz` in `/w/p`), a hard link's operand from the cwd.
/// Once a transfer placed the link at `transferred_to`, a symbolic link's
/// text is spelled from its new folder, while a hard link still names the same
/// file. A `..` there resolves through the host's links, which the lexical
/// target [`created_link_target`] gives does not show; the builder resolves it
/// (`models::common::link_target_resource`). `ln -r` computes its stored text
/// from the creator's directory before that text is resolved at `landed_at`.
/// `None` for a folder or cwd that is not rooted, or a creation that is no
/// literal `ln`.
pub(crate) fn created_link_target_spelling(
    creator_effect: &Effect,
    execution: &ExecutionNode,
    entry_named: &dyn Fn(&ResourceExpr) -> Option<ResourceExpr>,
    landed_at: &ResourceExpr,
) -> Option<String> {
    if creator_effect.operation.as_str() != "filesystem.create" {
        return None;
    }
    let Subject::Exec { argv, .. } = &execution.subject else {
        return None;
    };
    let (target, stored) = literal_link_target(
        argv,
        execution.cwd.as_ref(),
        &creator_effect.resource,
        creator_effect.attributes.get("symlink") == Some(&AttrValue::Bool(true)),
        true,
        entry_named,
        |target, _| !target.is_empty(),
    )?;
    let (text, base) = match stored {
        StoredLinkTarget::Text(text) => {
            let ResourceExpr::Concrete {
                identity: effinterp_proto::ResourceIdentity::FsPath { path },
            } = landed_at
            else {
                return None;
            };
            (text, crate::paths::parent_dir(path))
        }
        StoredLinkTarget::Inode(text) => {
            let Some(ResourceExpr::Concrete {
                identity: effinterp_proto::ResourceIdentity::FsPath { path },
            }) = execution.cwd.as_ref()
            else {
                return None;
            };
            (text, path.clone())
        }
        StoredLinkTarget::Computed => {
            let ResourceExpr::Concrete {
                identity: effinterp_proto::ResourceIdentity::FsPath { path: creator },
            } = &creator_effect.resource
            else {
                return None;
            };
            let ResourceExpr::Concrete {
                identity: effinterp_proto::ResourceIdentity::FsPath { path: target },
            } = target
            else {
                return None;
            };
            let ResourceExpr::Concrete {
                identity: effinterp_proto::ResourceIdentity::FsPath { path: landed },
            } = landed_at
            else {
                return None;
            };
            (
                relative_link_text(&crate::paths::parent_dir(creator), &target)?,
                crate::paths::parent_dir(landed),
            )
        }
    };
    if text.starts_with('/') {
        Some(text)
    } else {
        base.starts_with('/')
            .then(|| format!("{}/{text}", base.trim_end_matches('/')))
    }
}

/// The relative text `ln --relative` stores from the link's directory.
fn relative_link_text(from: &str, target: &str) -> Option<String> {
    if !from.starts_with('/') || !target.starts_with('/') {
        return None;
    }
    let from = from
        .split('/')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>();
    let target = target
        .split('/')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>();
    let common = from
        .iter()
        .zip(&target)
        .take_while(|(left, right)| left == right)
        .count();
    let text = std::iter::repeat_n("..", from.len() - common)
        .chain(target[common..].iter().copied())
        .collect::<Vec<_>>()
        .join("/");
    Some(if text.is_empty() { ".".into() } else { text })
}

/// How a link `ln` made holds what it names.
enum StoredLinkTarget {
    /// A hard link is the file's inode under another name: the one its
    /// operand, spelled here, names from the cwd.
    Inode(String),
    /// A symbolic link stores this text, resolved from its own folder.
    Text(String),
    /// `ln -sr` stores a relative text it computes from where it made the
    /// link.
    Computed,
}

/// Recovers a symbolic target for export from resolved words. A relative
/// operand needs evidence that the modeled destination is the link entry.
pub fn resolved_symlink_target(
    effect: &Effect,
    execution: &ExecutionNode,
    direct_entry: bool,
) -> Option<ResourceExpr> {
    let argv = execution
        .argv
        .iter()
        .map(|word| match word {
            ResourceExpr::Literal { value } => Some(value.as_str()),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()?;
    literal_link_target(
        &argv,
        execution.cwd.as_ref(),
        &effect.resource,
        true,
        false,
        &|_| None,
        |target, destination| {
            !target.is_empty()
                && !destination.is_empty()
                && !destination.ends_with(['/', '\\'])
                && (direct_entry || target.starts_with('/'))
        },
    )
    .map(|(target, _)| target)
}

fn literal_link_target(
    argv: &[impl AsRef<str>],
    cwd: Option<&ResourceExpr>,
    link: &ResourceExpr,
    symlink_effect: bool,
    placed_forms: bool,
    entry_named: &dyn Fn(&ResourceExpr) -> Option<ResourceExpr>,
    accept_operands: impl Fn(&str, &str) -> bool,
) -> Option<(ResourceExpr, StoredLinkTarget)> {
    let executable = argv.first()?.as_ref().rsplit('/').next()?;
    let copy = executable == "cp" && symlink_effect;
    if executable != "ln" && !copy {
        return None;
    }
    let mut symbolic = false;
    let mut relative = false;
    let mut target_directory = None;
    let mut operands = Vec::new();
    let mut flags = true;
    let mut i = 1;
    while i < argv.len() {
        let argument = argv[i].as_ref();
        if flags && argument == "--" {
            flags = false;
        } else if flags && argument == "-S" {
            i += 1;
            argv.get(i)?;
        } else if flags && argument.starts_with("--") {
            match argument {
                "--symbolic" if !copy => symbolic = true,
                "--symbolic-link" if copy => symbolic = true,
                "--relative" if !copy => relative = true,
                "--force" | "--no-dereference" | "--no-target-directory" | "--backup" => {}
                "--dereference"
                | "--no-clobber"
                | "--interactive"
                | "--remove-destination"
                | "--update"
                | "--verbose"
                    if copy => {}
                "--suffix" => {
                    i += 1;
                    argv.get(i)?;
                }
                "--target-directory" => {
                    i += 1;
                    target_directory = Some(argv.get(i)?.as_ref());
                }
                _ => target_directory = Some(argument.strip_prefix("--target-directory=")?),
            }
        } else if flags && argument.starts_with('-') && argument.len() > 1 {
            for (offset, flag) in argument[1..].char_indices() {
                match flag {
                    's' => symbolic = true,
                    'r' if !copy => relative = true,
                    'H' | 'd' | 'i' | 'p' | 'u' | 'x' | 'Z' if copy => {}
                    'f' | 'n' | 'T' | 'v' | 'b' | 'L' | 'P' => {}
                    't' => {
                        let rest = &argument[2 + offset..];
                        target_directory = Some(if rest.is_empty() {
                            i += 1;
                            argv.get(i)?.as_ref()
                        } else {
                            rest
                        });
                        break;
                    }
                    _ => return None,
                }
            }
        } else {
            operands.push(argument);
        }
        i += 1;
    }
    // The effect names the link by its entry, which the destination as argv
    // spells it may reach only through a linked directory.
    let names_link = |destination: &str| {
        let destination = crate::paths::resolve_fs_path_with_cwd(destination, cwd.cloned());
        destination == *link || entry_named(&destination).as_ref() == Some(link)
    };
    // `ln TARGET... DIRECTORY`, `ln -t DIRECTORY TARGET...` and `ln TARGET`
    // (the current directory) name each link after its target's last
    // component, inside the directory.
    let placed_in = |directory: &str, targets: &[&str]| {
        targets.iter().position(|target| {
            let name = target
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap_or("");
            !matches!(name, "" | "." | "..")
                && accept_operands(target, directory)
                && names_link(&format!("{}/{name}", directory.trim_end_matches('/')))
        })
    };
    let target = match (target_directory, operands.as_slice()) {
        (None, [target, destination]) if names_link(destination) => {
            accept_operands(target, destination).then_some(*target)?
        }
        _ if !placed_forms => return None,
        (Some(directory), targets) => targets[placed_in(directory, targets)?],
        (None, [target]) if !copy => placed_in(".", &[target]).and(Some(*target))?,
        (None, [_]) => return None,
        (None, [targets @ .., directory]) => targets[placed_in(directory, targets)?],
        (None, []) => return None,
    };
    // The recovered grammar and the emitted effect must agree on which kind
    // of link this is; a disagreement means one of them is describing
    // something this parse does not cover.
    if symbolic != symlink_effect || relative && !symbolic {
        return None;
    }
    if symbolic && !relative {
        // A symbolic link stores the target's spelling, which the kernel
        // resolves in the directory holding the link, not in the cwd that
        // created it.
        return Some((
            crate::paths::resolve_symlink_target(target, link)?,
            StoredLinkTarget::Text(target.to_string()),
        ));
    }
    // A hard link names the operand's inode. With --relative, ln likewise
    // resolves the operand from its cwd before computing the link text.
    Some((
        crate::paths::resolve_fs_path_with_cwd(target, cwd.cloned()),
        if symbolic {
            StoredLinkTarget::Computed
        } else {
            StoredLinkTarget::Inode(target.to_string())
        },
    ))
}
