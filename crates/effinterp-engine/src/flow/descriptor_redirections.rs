use std::collections::HashMap;

use effinterp_proto::{CausalAssurance, Port, ProvenanceRef};

use crate::builder::PlanBuilder;

use super::{BindEnd, PortBinding, port_binding};

/// Allocated descriptors have an identity, but no statically known OS number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Descriptor {
    Number(u32),
    Allocated(ProvenanceRef),
}

/// A stage redirection retains its resource effects while descriptors are
/// copied or replaced. Shell parsing and runtime fd numbers stay separate.
#[derive(Clone)]
pub(crate) struct Redirection {
    pub role: RedirRole,
    pub fd: Descriptor,
    pub dup: Option<DupTarget>,
    pub both: bool,
    pub read_effect: Option<u32>,
    pub write_effect: Option<u32>,
    /// The effects from the first index up to the second whose operation is
    /// a read: further files the same open may read in place of
    /// `read_effect`'s, as a `dotglob` pattern's hidden readings. Empty when
    /// the two are equal.
    pub alternative_reads: (u32, u32),
    /// Earlier filesystem writes that are other targets of this same open.
    pub alternative_writes: (u32, u32),
}

impl Redirection {
    /// Possible output effects of this descriptor open, in emission order.
    pub(crate) fn writes(&self, builder: &PlanBuilder) -> impl Iterator<Item = u32> {
        alternative_redirection_writes(builder, self.alternative_writes).chain(self.write_effect)
    }
}

#[derive(Clone)]
pub(crate) enum RedirRole {
    /// Restore the owning execution's stream after replaying inherited copies.
    Inherited(Descriptor),
    /// A shell-created channel, keyed by its pending stream stage.
    Channel {
        stage: u32,
        read: bool,
        write: bool,
    },
    In,
    Out,
    Append,
    ReadWrite,
    Dup,
}

#[derive(Clone)]
pub(crate) enum DupTarget {
    Fd(Descriptor),
    Move(Descriptor),
    Close,
}

/// Where a file descriptor points after redirections are applied.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum DescriptorDestination {
    /// Writes into the pipe to the next stage.
    PipeNext,
    /// Reads from the pipe from the previous stage.
    PipePrev,
    /// Inherited terminal / parent descriptor.
    External(Descriptor),
    Closed,
    Channel {
        stage: u32,
        read: bool,
        write: bool,
    },
    /// A file or socket, retaining its effects through descriptor copies.
    File {
        read_effect: Option<u32>,
        write_effect: Option<u32>,
        /// `Redirection::alternative_reads`.
        alternative_reads: (u32, u32),
        /// `Redirection::alternative_writes`.
        alternative_writes: (u32, u32),
    },
}

/// Resolve descriptor redirections in order: inherited, pipeline, then command-local.
pub(super) fn resolve_descriptor_redirections(
    i: usize,
    n: usize,
    inherited_redirs: &[Redirection],
    redirs: &[Redirection],
) -> HashMap<Descriptor, DescriptorDestination> {
    let mut fd = HashMap::from([
        (
            Descriptor::Number(0),
            DescriptorDestination::External(Descriptor::Number(0)),
        ),
        (
            Descriptor::Number(1),
            DescriptorDestination::External(Descriptor::Number(1)),
        ),
        (
            Descriptor::Number(2),
            DescriptorDestination::External(Descriptor::Number(2)),
        ),
    ]);
    apply_descriptor_redirections(&mut fd, inherited_redirs);
    // Pipeline descriptors replace the shell's inherited descriptors before
    // command-local redirections are applied.
    if i > 0 {
        fd.insert(Descriptor::Number(0), DescriptorDestination::PipePrev);
    }
    if i + 1 < n {
        fd.insert(Descriptor::Number(1), DescriptorDestination::PipeNext);
    }
    apply_descriptor_redirections(&mut fd, redirs);
    fd
}

/// What captures can observe from a command's standard output.
#[derive(PartialEq, Eq)]
pub(crate) enum StdoutDestination {
    Stdout,
    Stderr,
    File,
    Unknown,
}

pub(crate) fn stdout_destination(
    inherited: &[Redirection],
    local: &[Redirection],
) -> StdoutDestination {
    let stdout = Descriptor::Number(1);
    if inherited.iter().chain(local).all(|redir| {
        redir.fd != stdout
            && !redir.both
            && !matches!(redir.dup, Some(DupTarget::Move(source)) if source == stdout)
    }) {
        return StdoutDestination::Stdout;
    }
    match resolve_descriptor_redirections(0, 1, inherited, local).get(&Descriptor::Number(1)) {
        Some(DescriptorDestination::External(Descriptor::Number(1))) => StdoutDestination::Stdout,
        Some(DescriptorDestination::External(Descriptor::Number(2))) => StdoutDestination::Stderr,
        Some(DescriptorDestination::File {
            write_effect: Some(_),
            ..
        }) => StdoutDestination::File,
        _ => StdoutDestination::Unknown,
    }
}

/// Tests the descriptor after inherited and local redirections have both applied.
pub(crate) fn descriptor_open(
    inherited: &[Redirection],
    local: &[Redirection],
    descriptor: Descriptor,
) -> bool {
    matches!(resolve_descriptor_redirections(0, 1, inherited, local).get(&descriptor), Some(destination) if *destination != DescriptorDestination::Closed)
}

pub(crate) fn stdout_is_redirected(
    inherited: &[Redirection],
    local: &[Redirection],
    piped: bool,
    parent_stdout_redirected: bool,
) -> bool {
    if inherited.is_empty() && local.is_empty() {
        return piped || parent_stdout_redirected;
    }
    let stages = if piped { 2 } else { 1 };
    match resolve_descriptor_redirections(0, stages, inherited, local).get(&Descriptor::Number(1)) {
        Some(DescriptorDestination::External(Descriptor::Number(1))) => parent_stdout_redirected,
        Some(DescriptorDestination::External(_)) => false,
        _ => true,
    }
}

/// Whether the command's stdout is exactly its shell's stdout: not piped,
/// not sent to a file and not duplicated onto another descriptor, such as
/// `>&2`.
pub(crate) fn stdout_is_parent_stdout(
    inherited: &[Redirection],
    local: &[Redirection],
    piped: bool,
) -> bool {
    !piped
        && matches!(
            resolve_descriptor_redirections(0, 1, inherited, local).get(&Descriptor::Number(1)),
            Some(DescriptorDestination::External(Descriptor::Number(1)))
        )
}

/// The one file read feeding stdin after the command's own redirections.
pub(crate) fn stdin_file_read(local: &[Redirection], pipe_source: Option<u32>) -> Option<u32> {
    let stage = usize::from(pipe_source.is_some());
    match resolve_descriptor_redirections(stage, stage + 1, &[], local).get(&Descriptor::Number(0))
    {
        Some(DescriptorDestination::PipePrev) => pipe_source,
        Some(DescriptorDestination::File {
            read_effect,
            alternative_reads: (start, end),
            ..
        }) if start == end => *read_effect,
        _ => None,
    }
}

/// The standard stream a descriptor copies when the command's own
/// redirections made it a duplicate of another of its standard streams
/// (`2<&0`). A copy an earlier `exec` made duplicates the shell's stream,
/// which a pipeline later replaces, so only command-local copies count.
pub(crate) fn descriptor_stream(local: &[Redirection], descriptor: Descriptor) -> Option<u32> {
    match resolve_descriptor_redirections(0, 1, &[], local).get(&descriptor) {
        Some(DescriptorDestination::External(Descriptor::Number(stream)))
            if *stream <= 2 && descriptor != Descriptor::Number(*stream) =>
        {
            Some(*stream)
        }
        _ => None,
    }
}

/// Resolves a descriptor to a pending channel stage only when it is writable.
pub(crate) fn descriptor_channel(
    inherited: &[Redirection],
    local: &[Redirection],
    descriptor: Descriptor,
) -> Option<u32> {
    match resolve_descriptor_redirections(0, 1, inherited, local).get(&descriptor) {
        Some(DescriptorDestination::Channel {
            stage, write: true, ..
        }) => Some(*stage),
        _ => None,
    }
}

/// Restores only the descriptors modified by a temporary redirection scope.
pub(crate) fn restore_descriptors(
    inherited: &[Redirection],
    local: &[Redirection],
) -> Vec<Redirection> {
    let table = resolve_descriptor_redirections(0, 1, inherited, &[]);
    let mut descriptors: Vec<_> = local
        .iter()
        .flat_map(|redir| {
            if redir.both {
                vec![Descriptor::Number(1), Descriptor::Number(2)]
            } else {
                vec![redir.fd]
            }
        })
        .collect();
    descriptors.sort_unstable();
    descriptors.dedup();
    descriptors
        .into_iter()
        .map(|fd| {
            let mut redir = Redirection {
                role: RedirRole::Dup,
                fd,
                dup: Some(DupTarget::Close),
                both: false,
                read_effect: None,
                write_effect: None,
                alternative_reads: (0, 0),
                alternative_writes: (0, 0),
            };
            match table.get(&fd) {
                Some(DescriptorDestination::File {
                    read_effect,
                    write_effect,
                    alternative_reads,
                    alternative_writes,
                }) => {
                    redir.role = RedirRole::ReadWrite;
                    redir.read_effect = *read_effect;
                    redir.write_effect = *write_effect;
                    redir.alternative_reads = *alternative_reads;
                    redir.alternative_writes = *alternative_writes;
                }
                Some(DescriptorDestination::External(source)) => {
                    redir.role = RedirRole::Inherited(*source)
                }
                Some(DescriptorDestination::Channel { stage, read, write }) => {
                    redir.role = RedirRole::Channel {
                        stage: *stage,
                        read: *read,
                        write: *write,
                    }
                }
                _ => {}
            }
            redir
        })
        .collect()
}

fn apply_descriptor_redirections(
    fd: &mut HashMap<Descriptor, DescriptorDestination>,
    redirs: &[Redirection],
) {
    for r in redirs {
        let file = DescriptorDestination::File {
            read_effect: r.read_effect,
            write_effect: r.write_effect,
            alternative_reads: r.alternative_reads,
            alternative_writes: r.alternative_writes,
        };
        match r.role {
            RedirRole::Inherited(source) => {
                fd.insert(r.fd, DescriptorDestination::External(source));
            }
            RedirRole::Channel { stage, read, write } => {
                fd.insert(r.fd, DescriptorDestination::Channel { stage, read, write });
            }
            RedirRole::In | RedirRole::ReadWrite => {
                fd.insert(r.fd, file);
            }
            RedirRole::Out | RedirRole::Append => {
                if r.both {
                    fd.insert(Descriptor::Number(1), file);
                    fd.insert(Descriptor::Number(2), file);
                } else {
                    fd.insert(r.fd, file);
                }
            }
            RedirRole::Dup => {
                let target = match &r.dup {
                    Some(DupTarget::Fd(m) | DupTarget::Move(m)) => fd
                        .get(m)
                        .copied()
                        .unwrap_or(DescriptorDestination::External(*m)),
                    Some(DupTarget::Close) | None => DescriptorDestination::Closed,
                };
                fd.insert(
                    r.fd,
                    if r.read_effect.is_some() || r.write_effect.is_some() {
                        file
                    } else {
                        target
                    },
                );
                if let Some(DupTarget::Move(source)) = r.dup {
                    fd.insert(source, DescriptorDestination::Closed);
                }
            }
        }
    }
}

/// Intra-stage bindings for resource redirections: a read on stdin feeds the
/// stage's stdin; a write on stdout/stderr is fed by that port. A stage that
/// runs no command (`> file`, the redirection of `{ …; } > file`) prints
/// nothing, so its write is fed by no port: the commands inside a redirected
/// group feed it through their own stages.
pub(super) fn descriptor_redirection_bindings(
    builder: &PlanBuilder,
    fd: &HashMap<Descriptor, DescriptorDestination>,
    commandless: bool,
) -> Vec<PortBinding> {
    let mut b = Vec::new();
    if let Some(DescriptorDestination::File {
        read_effect: Some(effect),
        alternative_reads,
        ..
    }) = fd.get(&Descriptor::Number(0))
    {
        for effect in alternative_redirection_reads(builder, *alternative_reads).chain([*effect]) {
            b.push(port_binding(
                BindEnd::Effect(effect),
                BindEnd::Port(Port::Stdin),
                CausalAssurance::Exact,
            ));
        }
    }
    // The final destination includes persistent redirects, pipeline overrides,
    // and command-local descriptor copies. Only surviving writes consume output.
    for (descriptor, port) in [(1, Port::Stdout), (2, Port::Stderr)] {
        if !commandless
            && let Some(DescriptorDestination::File {
                write_effect: Some(effect),
                alternative_writes,
                ..
            }) = fd.get(&Descriptor::Number(descriptor))
        {
            for effect in
                alternative_redirection_writes(builder, *alternative_writes).chain([*effect])
            {
                b.push(port_binding(
                    BindEnd::Port(port.clone()),
                    BindEnd::Effect(effect),
                    CausalAssurance::Exact,
                ));
            }
        }
    }
    b
}

/// The reads among `Redirection::alternative_reads`.
pub(super) fn alternative_redirection_reads(
    builder: &PlanBuilder,
    (start, end): (u32, u32),
) -> impl Iterator<Item = u32> {
    (start..end)
        .filter(|effect| builder.effect_operation(*effect as usize) == Some("filesystem.read"))
}

pub(super) fn alternative_redirection_writes(
    builder: &PlanBuilder,
    (start, end): (u32, u32),
) -> impl Iterator<Item = u32> {
    (start..end)
        .filter(|effect| builder.effect_operation(*effect as usize) == Some("filesystem.write"))
}
