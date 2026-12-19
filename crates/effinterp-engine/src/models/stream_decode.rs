//! Decompressors and archivers whose standard output is the decoded bytes of
//! their input. Nah types decompression as decoding: the invocation states a
//! `process.stream_transform` that its input feeds and its output carries, the
//! effect the decoded-payload rule follows into code execution. gzip states it
//! in its own model, and xz and bzip2 in theirs when they decode in place;
//! `STREAM_DECODERS` states it for the compressors' stdout spellings, whether
//! a declarative model owns the command (`with_stream_decode`) or not
//! (`StreamDecoders`). A decompression of files on disk says so
//! ([`DECOMPRESSED_FROM`]), as an archiver's own decompression (`tar -z`)
//! reads the same bytes; so does an extraction of archive members to stdout
//! (`dpkg-deb --fsys-tarfile`, `ar p`, `7z x -so`).

use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CausalAssurance,
    CoverageLevel, Domain, Port, ProvenanceRef, ResourceExpr, ResourceIdentity, ResourcePattern,
};

use crate::builder::PlanBuilder;
use crate::flow::{BindEnd, FlowStage, PortBinding};
use crate::models::args::{Flag, FlagSpec, Scanned, scan_with_value_indices};
use crate::models::common::{
    arg_effect, code_execution_resource, fs_full_no_spawn, operand_effect, physical_operand_path,
    physical_spelled_path, program_input_attrs, program_output_attrs,
    unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx, ModelCausalBinding};
use crate::value::unresolved_resource;
use crate::word::Word;

/// Where one command writes what it decodes, and when it decodes at all.
enum DecodeWhen {
    /// A `*cat` spelling always decodes, to stdout.
    Always,
    /// Decodes when the name implies it or a `decompress` flag is given, to
    /// stdout when a `stdout` flag is given or every input is stdin.
    Flags {
        decompress: Option<&'static [&'static str]>,
        stdout: &'static [&'static str],
    },
    /// Zstandard decodes under `-d` (or as `zstdcat`, which implies `-dc`);
    /// the last of `-o FILE` and `-c` names the output.
    Zstd { cat: bool },
    /// LZ4 decodes under `-d` (or as `lz4cat`, which implies `-dcm`); `-c`
    /// writes to stdout, and without `-m` a second operand names the output,
    /// `-` being stdout.
    Lz4 { cat: bool },
    /// `7z x` and `7z e` write the extracted members to stdout under `-so`.
    SevenZipStdout,
    /// `uudecode` writes to `-o FILE`, to stdout under `-p` or `-o
    /// /dev/stdout`, and otherwise to the file its encoded header names.
    Uudecode,
}

/// Whether a decode removes its input files afterwards. `--rm` and `-k` or
/// `--keep` set it, the last one winning.
#[derive(Clone, Copy, PartialEq)]
enum Removal {
    Never,
    /// LZ4 removes its inputs even after decoding to stdout.
    EvenToStdout,
    /// Zstandard ignores `--rm` when the output is stdout.
    UnlessStdout,
}

/// The attribute of a decompressor's `decode`, or of an archiver's `extract`
/// of members to stdout, whose compressed or archived bytes all come from
/// files on disk the invocation reads, by name or through its stdin
/// redirected from a file: the value `file`. Unpacking them reveals what
/// those files already hold, as `tar -xzf FILE` does; the decoded-payload
/// rule reads it to tell this transform from one of bytes the request
/// spells, pipes or decodes from text. A text decoder (`base64 -d`,
/// `uudecode`) never carries it.
pub(crate) const DECOMPRESSED_FROM: &str = "decompressed_from";

/// The [`DECOMPRESSED_FROM`] attribute of a decompression or archive-member
/// extraction whose `inputs` are its input operands, stdin standing for none
/// or `-`, when every one names a file on disk ([`names_file_on_disk`]).
/// Stdin counts only when the shell redirects a file to it, a `cat FILE`
/// pipe supplies it, or a pipe from an unpacking of files on disk does
/// ([`only_unpacks_files_on_disk`]): a chain of unpackings of a file on
/// disk (`ar p tool.deb data.tar.gz | tar -xz`, `tar -xOf t.tar | tar -x`)
/// keeps its standing.
pub(crate) fn unpacked_from_files_attr<'w>(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    inputs: impl IntoIterator<Item = &'w Word>,
) -> Option<(&'static str, &'static str)> {
    let on_disk = |word: &Word| names_file_on_disk(builder, ctx, word);
    let (mut named, mut stdin) = (false, false);
    for input in inputs {
        if input.as_literal() == Some("-") {
            stdin = true;
        } else if on_disk(input) {
            named = true;
        } else {
            return None;
        }
    }
    let stdin_on_disk = || {
        ctx.stdin.is_some_and(|stdin| {
            stdin.unpacked_from_files || stdin.file.as_ref().is_some_and(|file| on_disk(file))
        })
    };
    // No named input, or a `-` among them, reads stdin.
    let reads_stdin = stdin || !named;
    (!reads_stdin || stdin_on_disk()).then_some((DECOMPRESSED_FROM, "file"))
}

/// Whether the command whose execution is `execution`, among the effects
/// from slot `start` on, only unpacks files on disk to its output: it
/// states at least one transform, every transform carries
/// [`DECOMPRESSED_FROM`], and everything else it states is a read of a
/// file or of its environment, or a write of the archive's members. A download (`tar -xOf host:t.tar`, which
/// GNU tar fetches), a code execution (`--checkpoint-action=exec=...`,
/// `-F CMD`), any other write, or a program launched beneath it may put other
/// bytes on its stdout, so none of those keeps the standing. Its stdout
/// then holds what those files hold, unpacked, which the shell hands a
/// consumer as `StdinValue::unpacked_from_files`.
pub(crate) fn only_unpacks_files_on_disk(
    builder: &PlanBuilder,
    execution: effinterp_proto::ExecutionNodeRef,
    start: usize,
) -> bool {
    let mut transforms = 0;
    for slot in start..builder.effects_len() {
        let Some(effect_execution) = builder.effect_execution(slot) else {
            continue;
        };
        if !builder.execution_is_within(execution, effect_execution) {
            continue;
        }
        if effect_execution != execution {
            return false;
        }
        match builder.effect_operation(slot) {
            Some("process.stream_transform") => {
                if builder.effect_string_attribute(slot, DECOMPRESSED_FROM) != Some("file") {
                    return false;
                }
                transforms += 1;
            }
            // The command's own launch.
            Some("process.exec") => {}
            // A read of a file (its metadata too) or of its environment.
            Some("filesystem.read" | "environment.read") => {}
            // A member it may write to disk instead (`unzip -p` under
            // options from `UNZIP`) holds the same archive's bytes and puts
            // nothing else on stdout.
            Some("filesystem.write")
                if builder.effect_flag_attribute(slot, crate::models::common::ARCHIVE_MEMBERS) => {}
            _ => return false,
        }
    }
    transforms > 0
}

/// Whether a word names files that were on disk before the request, as the
/// word reads now: a literal path ([`file_on_disk`]), a computed one with a
/// literal file name ([`computed_file_on_disk`]) or a final-name glob
/// ([`globbed_files_on_disk`]). A literal path's `..` components resolve
/// through the host's links as the command's own read resolves them
/// ([`physical_operand_path`]): `d/../dev/stdin` names `/dev/stdin` when `d`
/// links to `/dev`, and names no file on disk while the host has not said
/// what `d` is. A copy model asks it of its sources before it runs
/// ([`PlanBuilder::note_copy_of_files_on_disk`]).
pub(crate) fn names_file_on_disk(builder: &PlanBuilder, ctx: &InvocationCtx, word: &Word) -> bool {
    let Some(resource) = physical_operand_path(builder, ctx, word) else {
        return false;
    };
    match resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => file_on_disk(builder, &path, 0),
        ResourceExpr::Join { parts } => computed_file_on_disk(builder, &parts),
        ResourceExpr::Pattern {
            pattern: ResourcePattern::FsPath { glob, .. },
        } => globbed_files_on_disk(builder, &glob),
        _ => false,
    }
}

/// Whether a transfer's source word names files on disk whose bytes the
/// transfer carries ([`names_file_on_disk`]), for a copy model to ask of its
/// sources before it runs ([`PlanBuilder::note_copy_of_files_on_disk`]). A
/// path a link the call made stands at or names
/// ([`PlanBuilder::names_created_link`]) does not count: `mv` and `cp -P`
/// carry the link itself, which a relative link's new folder can retarget
/// (`ln -s ../dev/stdin a && mv a /tmp/b`), and a moved hard link or
/// target keeps sharing its bytes with the other name.
pub(crate) fn names_copied_file_on_disk(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    word: &Word,
) -> bool {
    names_file_on_disk(builder, ctx, word)
        && !matches!(
            physical_operand_path(builder, ctx, word),
            Some(ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            }) if builder.names_created_link(&path)
        )
}

/// Whether reading `path` reads a file that was on disk before the request:
/// a path outside the device and process trees ([`outside_device_trees`])
/// that no earlier step of the call changed, that an earlier step copied
/// from such a file as `written_source` predicts it, or whose every earlier
/// change is a copy, move or install of files on disk
/// ([`changed_only_by_local_copies`]). A link an earlier step surely made
/// there ([`linked_file_on_disk`]) reads what it names. A step that wrote
/// bytes the request spells, made a pipe there, or wrote bytes nah cannot
/// name (`printf ... > s`, `dd of=s`) leaves what the request put there.
fn file_on_disk(builder: &PlanBuilder, path: &str, copies: usize) -> bool {
    use crate::builder::WrittenSource;
    if let Some(linked) = linked_file_on_disk(builder, path, copies) {
        return linked;
    }
    outside_device_trees(path)
        // Only a step that names the path or a directory above it counts:
        // aliases the host would have to resolve stay the host's files.
        && match builder.written_source(path, |_, _| false) {
            WrittenSource::Host => true,
            WrittenSource::Copied { path, .. } => {
                copies < 4 && file_on_disk(builder, &path, copies + 1)
            }
            WrittenSource::Stale { .. } | WrittenSource::Ambiguous => {
                changed_only_by_local_copies(builder, path)
            }
            _ => false,
        }
}

/// Whether the link an earlier step of the call surely made at `path`
/// (`ln -s ../t.tar.gz t.tar.gz`, `ln -sf`, a hard `ln` or `cp -l`) names a
/// file on disk, or `None` where the call made no such link there. What it
/// names is its stored text spelled from the link's folder (a hard link's
/// operand from the cwd), resolved through the host's links as an
/// operand's `..` is ([`physical_spelled_path`]): `ln -s d/../dev/stdin s`
/// names `/dev/stdin` when `d` links to `/dev`, and nothing on disk while
/// the host has not said what `d` is. A step after the link that changes
/// `path` or a folder above it (`printf blob > s`, through the link or
/// over it) leaves bytes the link's target does not show, so the link
/// carries no standing then.
fn linked_file_on_disk(builder: &PlanBuilder, path: &str, copies: usize) -> Option<bool> {
    let link = builder.surely_created_link(path)?;
    let effects = builder.effects_since(0);
    let reaches_path = |effect: &effinterp_proto::Effect| {
        is_earlier_mutation(builder, effect) && mutation_reaches(&effect.resource, path)
    };
    let changed_since = effects[link.slot + 1..].iter().any(reaches_path);
    // Without `--force` the link fails (EEXIST) over an entry an earlier
    // step may have put at the name, and the name keeps that step's bytes.
    let forced = effects[link.slot].attributes.get("force") == Some(&AttrValue::Bool(true));
    // A folder `mkdir` made above the name holds nothing yet.
    let folder_above = |effect: &effinterp_proto::Effect| {
        effect.operation.as_str() == "filesystem.create"
            && effect.attributes.get("directory") == Some(&AttrValue::Bool(true))
            && !matches!(&effect.resource, ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path: made },
            } if made == path)
    };
    let filled_before = effects[..link.slot].iter().any(|effect| {
        reaches_path(effect)
            && !folder_above(effect)
            && !matches!(
                effect.operation.as_str(),
                "filesystem.delete" | "filesystem.move"
            )
    });
    if changed_since || !forced && filled_before || copies >= 4 {
        return Some(false);
    }
    let Some(spelling) = link.spelling else {
        return Some(false);
    };
    Some(match physical_spelled_path(builder, &spelling) {
        Some(Some(target)) => file_on_disk(builder, &target, copies + 1),
        Some(None) => file_on_disk(builder, &link.target, copies + 1),
        None => false,
    })
}

/// Whether a change of `resource` may reach `path`: it names the path or a
/// folder above it, or a path nah cannot name.
fn mutation_reaches(resource: &ResourceExpr, path: &str) -> bool {
    match resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path: changed },
        } => changed == path || path.starts_with(&format!("{}/", changed.trim_end_matches('/'))),
        _ => true,
    }
}

/// Whether every earlier change that names `path` or a directory above it is
/// a copy, move or install whose sources were all files on disk when it ran
/// (`cp ../t.tar.gz .`, `mv dl/t.tar.gz .`), and there is at least one.
/// Every such change counts, not only the last, so a request write on one
/// branch and a copy on another still leave the request's bytes possible.
/// A change nah cannot name may be any of them. A delete, or a move's record
/// of the source it vacates, puts no bytes anywhere and is not counted.
fn changed_only_by_local_copies(builder: &PlanBuilder, path: &str) -> bool {
    let mut copied = false;
    for (slot, effect) in builder.effects_since(0).iter().enumerate() {
        if !is_earlier_mutation(builder, effect)
            || matches!(
                effect.operation.as_str(),
                "filesystem.delete" | "filesystem.move"
            )
        {
            continue;
        }
        if !mutation_reaches(&effect.resource, path) {
            continue;
        }
        if !builder.copies_files_on_disk(slot as u32) {
            return false;
        }
        copied = true;
    }
    copied
}

/// Whether every file a glob (`/srv/pkgs/*.tar.gz`) matches was on disk
/// before the request. Only its final name may hold a wildcard, so the
/// directory it lists is a literal one outside the device and process trees
/// ([`outside_device_trees`]); `/[d]ev/stdin` and `/d*/stdin` are not. No
/// earlier step of the call may have changed a path the glob matches, the
/// directory or one above it, or a path nah cannot name.
fn globbed_files_on_disk(builder: &PlanBuilder, glob: &str) -> bool {
    let Some((directory, _)) = glob.rsplit_once('/') else {
        return false;
    };
    let wildcard = ['*', '?', '[', ']', '{', '}', '\\'];
    if directory.contains(wildcard) || !outside_device_trees(glob) {
        return false;
    }
    !earlier_mutations(builder).any(|effect| match &effect.resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => {
            effinterp_proto::glob_match(glob, path) != Ok(false)
                || directory == path
                || directory.starts_with(&format!("{}/", path.trim_end_matches('/')))
        }
        _ => true,
    })
}

/// The effects already in the plan, in this realm, that may change a path:
/// every filesystem operation but a read or a metadata query.
fn earlier_mutations(builder: &PlanBuilder) -> impl Iterator<Item = &effinterp_proto::Effect> {
    builder
        .effects_since(0)
        .iter()
        .filter(|effect| is_earlier_mutation(builder, effect))
}

/// Whether an effect already in the plan may change a path in this realm.
fn is_earlier_mutation(builder: &PlanBuilder, effect: &effinterp_proto::Effect) -> bool {
    let operation = effect.operation.as_str();
    effect.realm == builder.current_realm()
        && operation.starts_with("filesystem.")
        && !matches!(operation, "filesystem.read" | "filesystem.metadata")
}

/// Whether a computed path (`"$D/tool.tgz"`) reads a file that was on disk
/// before the request. Its directory is unknown, so it might be a device or
/// descriptor tree, but a literal final name with a dot (`tool.tgz`) names
/// nothing such a tree holds that carries the request's bytes (`0`,
/// `fd/0`, `stdin`). No earlier step of the call may have written a path of
/// that name, or a path nah cannot name, since it may be the same file.
fn computed_file_on_disk(builder: &PlanBuilder, parts: &[ResourceExpr]) -> bool {
    let Some(ResourceExpr::Concrete {
        identity: ResourceIdentity::FsPath { path: tail },
    }) = parts.last()
    else {
        return false;
    };
    let Some((_, name)) = tail.rsplit_once('/') else {
        return false;
    };
    let literal_dotdot = parts.iter().any(|part| {
        matches!(part, ResourceExpr::Concrete { identity: ResourceIdentity::FsPath { path } }
            if path.split('/').any(|component| component == ".."))
    });
    if literal_dotdot || name.trim_start_matches('.').find('.').is_none() {
        return false;
    }
    !earlier_mutations(builder).any(|effect| match &effect.resource {
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => path.rsplit('/').next() == Some(name),
        _ => true,
    })
}

/// Whether a path names a file on disk rather than a device, a process's
/// descriptor or a pipe. A POSIX path is absolute, has no `..` component,
/// and its first component names neither `dev` nor `proc` in any case. A
/// Windows path starts with a drive (`C:/`), has no `..` component, and no
/// component names a reserved device (`NUL`, `CON`, `COM1`, `CONIN$`, ...,
/// with any extension); the `//./` and `//?/` namespaces are not files.
fn outside_device_trees(path: &str) -> bool {
    if let Some(rest) = path.strip_prefix('/') {
        let first = rest.split('/').next().unwrap_or_default();
        return !first.is_empty()
            && ![".", "..", "dev", "proc"]
                .iter()
                .any(|tree| first.eq_ignore_ascii_case(tree))
            && !rest.split('/').any(|component| component == "..");
    }
    let Some(rest) = windows_drive_path(path) else {
        return false;
    };
    rest.split(['/', '\\'])
        .all(|component| component != ".." && !windows_device_name(component))
}

/// The rest of a Windows path after its drive and root (`C:/`), if it has one.
fn windows_drive_path(path: &str) -> Option<&str> {
    let mut chars = path.chars();
    let drive = chars.next()?;
    (drive.is_ascii_alphabetic() && chars.next()? == ':' && matches!(chars.next()?, '/' | '\\'))
        .then_some(chars.as_str())
}

/// Whether a path component opens a Windows device whatever its directory:
/// a reserved name before any extension, stream suffix or trailing spaces.
fn windows_device_name(component: &str) -> bool {
    let stem = component
        .split(['.', ':'])
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ');
    let numbered = |prefix: &str| {
        stem.len() == 4
            && stem
                .get(..3)
                .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
            && stem.as_bytes()[3].is_ascii_digit()
    };
    ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$"]
        .iter()
        .any(|name| stem.eq_ignore_ascii_case(name))
        || numbered("COM")
        || numbered("LPT")
}

struct StreamDecoder {
    name: &'static str,
    when: DecodeWhen,
    spec: FlagSpec<'static>,
    /// Flags that print no decoded content at all (a test, a listing, help).
    elsewhere: &'static [&'static str],
    removal: Removal,
}

/// A flag list plus the compression levels `-0` to `-9`, which cluster.
macro_rules! with_levels {
    ($($flag:literal),* $(,)?) => {
        &[$($flag,)* "-0", "-1", "-2", "-3", "-4", "-5", "-6", "-7", "-8", "-9"]
    };
}

const ZSTD: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: false,
    value_flags: &["-o", "-D", "-T", "-M", "--memory", "--format"],
    known_flags: with_levels!(
        "-d",
        "--decompress",
        "--uncompress",
        "-c",
        "--stdout",
        "-f",
        "--force",
        "-k",
        "--keep",
        "--rm",
        "-q",
        "--quiet",
        "-v",
        "--verbose",
        "-z",
        "--compress",
        "-t",
        "--test",
        "-l",
        "--list",
        "--no-progress",
        "--sparse",
        "--no-sparse",
        "--ultra",
        "--fast",
        "--long",
        "-h",
        "-H",
        "--help",
        "-V",
        "--version",
    ),
};
const ZSTD_ELSEWHERE: &[&str] = &[
    "-t",
    "--test",
    "-l",
    "--list",
    "-h",
    "-H",
    "--help",
    "-V",
    "--version",
    "-z",
    "--compress",
];

const XZ: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: true,
    value_flags: &[
        "-F",
        "--format",
        "-C",
        "--check",
        "-T",
        "--threads",
        "-M",
        "--memlimit",
        "-S",
        "--suffix",
    ],
    known_flags: with_levels!(
        "-z",
        "--compress",
        "-d",
        "--decompress",
        "--uncompress",
        "-t",
        "--test",
        "-l",
        "--list",
        "-k",
        "--keep",
        "-f",
        "--force",
        "-c",
        "--stdout",
        "--to-stdout",
        "--single-stream",
        "--no-sparse",
        "-q",
        "--quiet",
        "-v",
        "--verbose",
        "-Q",
        "--no-warn",
        "-e",
        "--extreme",
        "-h",
        "-H",
        "--help",
        "--long-help",
        "--info-memory",
        "-V",
        "--version",
    ),
};
const XZ_ELSEWHERE: &[&str] = &[
    "-t",
    "--test",
    "-l",
    "--list",
    "-h",
    "-H",
    "--help",
    "--long-help",
    "--info-memory",
    "-V",
    "--version",
    "-z",
    "--compress",
];

const BZIP2: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: true,
    value_flags: &[],
    known_flags: with_levels!(
        "-d",
        "--decompress",
        "-z",
        "--compress",
        "-k",
        "--keep",
        "-f",
        "--force",
        "-t",
        "--test",
        "-c",
        "--stdout",
        "-q",
        "--quiet",
        "-v",
        "--verbose",
        "-s",
        "--small",
        "--fast",
        "--best",
        "-L",
        "--license",
        "-V",
        "--version",
        "-h",
        "--help",
    ),
};
const BZIP2_ELSEWHERE: &[&str] = &[
    "-t",
    "--test",
    "-L",
    "--license",
    "-V",
    "--version",
    "-h",
    "--help",
    "-z",
    "--compress",
];

const LZ4: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: false,
    value_flags: &["-B"],
    known_flags: with_levels!(
        "-d",
        "--decompress",
        "--uncompress",
        "-c",
        "--stdout",
        "--to-stdout",
        "-f",
        "--force",
        "-k",
        "--keep",
        "--rm",
        "-q",
        "--quiet",
        "-v",
        "--verbose",
        "-m",
        "--multiple",
        "-t",
        "--test",
        "-l",
        "--list",
        "-z",
        "--compress",
        "--fast",
        "--best",
        "--no-frame-crc",
        "--content-size",
        "--sparse",
        "--no-sparse",
        "-h",
        "-H",
        "--help",
        "-V",
        "--version",
    ),
};
const LZ4_ELSEWHERE: &[&str] = &[
    "-t",
    "--test",
    "--list",
    "-h",
    "-H",
    "--help",
    "-V",
    "--version",
    "-z",
    "--compress",
];

const PIGZ: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: false,
    value_flags: &["-b", "--blocksize", "-p", "--processes", "-S", "--suffix"],
    known_flags: with_levels!(
        "-d",
        "--decompress",
        "-c",
        "--stdout",
        "-f",
        "--force",
        "-k",
        "--keep",
        "-q",
        "--quiet",
        "-v",
        "--verbose",
        "-n",
        "--no-name",
        "-N",
        "--name",
        "-m",
        "--no-time",
        "-M",
        "--time",
        "-l",
        "--list",
        "-t",
        "--test",
        "-z",
        "--zlib",
        "-K",
        "--zip",
        "-i",
        "--independent",
        "-R",
        "--rsyncable",
        "--fast",
        "--best",
        "-h",
        "--help",
        "-V",
        "--version",
        "-L",
        "--license",
    ),
};
const PIGZ_ELSEWHERE: &[&str] = &[
    "-l",
    "--list",
    "-t",
    "--test",
    "-h",
    "--help",
    "-V",
    "--version",
    "-L",
    "--license",
];

const UUDECODE: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: true,
    value_flags: &["-o", "--output-file"],
    known_flags: &["-c", "-i", "-p", "-r", "-s", "--help", "--version"],
};

const SEVEN_ZIP: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: false,
    value_flags: &[],
    known_flags: &[],
};

/// The decoders this module states. A name a declarative model owns is
/// wrapped by `with_stream_decode`; the rest belong to `StreamDecoders`.
const STREAM_DECODERS: &[StreamDecoder] = &[
    StreamDecoder {
        name: "zstd",
        when: DecodeWhen::Zstd { cat: false },
        spec: ZSTD,
        elsewhere: ZSTD_ELSEWHERE,
        removal: Removal::UnlessStdout,
    },
    StreamDecoder {
        name: "zstdcat",
        when: DecodeWhen::Zstd { cat: true },
        spec: ZSTD,
        elsewhere: ZSTD_ELSEWHERE,
        removal: Removal::UnlessStdout,
    },
    StreamDecoder {
        name: "xz",
        when: DecodeWhen::Flags {
            decompress: Some(&["-d", "--decompress", "--uncompress"]),
            stdout: &["-c", "--stdout", "--to-stdout"],
        },
        spec: XZ,
        elsewhere: XZ_ELSEWHERE,
        removal: Removal::Never,
    },
    StreamDecoder {
        name: "unxz",
        when: DecodeWhen::Flags {
            decompress: None,
            stdout: &["-c", "--stdout", "--to-stdout"],
        },
        spec: XZ,
        elsewhere: XZ_ELSEWHERE,
        removal: Removal::Never,
    },
    StreamDecoder {
        name: "xzcat",
        when: DecodeWhen::Always,
        spec: XZ,
        elsewhere: XZ_ELSEWHERE,
        removal: Removal::Never,
    },
    StreamDecoder {
        name: "lzcat",
        when: DecodeWhen::Always,
        spec: XZ,
        elsewhere: XZ_ELSEWHERE,
        removal: Removal::Never,
    },
    StreamDecoder {
        name: "bzip2",
        when: DecodeWhen::Flags {
            decompress: Some(&["-d", "--decompress"]),
            stdout: &["-c", "--stdout"],
        },
        spec: BZIP2,
        elsewhere: BZIP2_ELSEWHERE,
        removal: Removal::Never,
    },
    StreamDecoder {
        name: "bunzip2",
        when: DecodeWhen::Flags {
            decompress: None,
            stdout: &["-c", "--stdout"],
        },
        spec: BZIP2,
        elsewhere: BZIP2_ELSEWHERE,
        removal: Removal::Never,
    },
    StreamDecoder {
        name: "bzcat",
        when: DecodeWhen::Always,
        spec: BZIP2,
        elsewhere: BZIP2_ELSEWHERE,
        removal: Removal::Never,
    },
    StreamDecoder {
        name: "lz4",
        when: DecodeWhen::Lz4 { cat: false },
        spec: LZ4,
        elsewhere: LZ4_ELSEWHERE,
        removal: Removal::EvenToStdout,
    },
    StreamDecoder {
        name: "lz4cat",
        when: DecodeWhen::Lz4 { cat: true },
        spec: LZ4,
        elsewhere: LZ4_ELSEWHERE,
        removal: Removal::EvenToStdout,
    },
    StreamDecoder {
        name: "pigz",
        when: DecodeWhen::Flags {
            decompress: Some(&["-d", "--decompress"]),
            stdout: &["-c", "--stdout"],
        },
        spec: PIGZ,
        elsewhere: PIGZ_ELSEWHERE,
        removal: Removal::Never,
    },
    StreamDecoder {
        name: "uudecode",
        when: DecodeWhen::Uudecode,
        spec: UUDECODE,
        elsewhere: &["--help", "--version"],
        removal: Removal::Never,
    },
    StreamDecoder {
        name: "7z",
        when: DecodeWhen::SevenZipStdout,
        spec: SEVEN_ZIP,
        elsewhere: &[],
        removal: Removal::Never,
    },
    StreamDecoder {
        name: "7za",
        when: DecodeWhen::SevenZipStdout,
        spec: SEVEN_ZIP,
        elsewhere: &[],
        removal: Removal::Never,
    },
    // The 7z-only reduced build and the 7-Zip 21+ console, whose `x` and
    // `e` read the same switches.
    StreamDecoder {
        name: "7zr",
        when: DecodeWhen::SevenZipStdout,
        spec: SEVEN_ZIP,
        elsewhere: &[],
        removal: Removal::Never,
    },
    StreamDecoder {
        name: "7zz",
        when: DecodeWhen::SevenZipStdout,
        spec: SEVEN_ZIP,
        elsewhere: &[],
        removal: Removal::Never,
    },
];

/// An invocation that writes decoded bytes: the input words it reads (stdin
/// when none), the other files the decode reads (a dictionary, a member
/// list), the transform it states, where the decoded bytes go and whether
/// it removes its inputs afterwards.
struct DecodedStream<'a> {
    inputs: Vec<(u32, &'a Word)>,
    /// Its output unpacks the bytes of its inputs, decompressed or extracted
    /// as archive members (every decoder but `uudecode`'s text), so an
    /// unpacking of files on disk says so ([`DECOMPRESSED_FROM`]).
    unpacks_inputs: bool,
    other_reads: Vec<(u32, Word)>,
    transform: &'static [(&'static str, &'static str)],
    output: Output,
    removes_inputs: bool,
    rejected_flags: Vec<(u32, String)>,
}

enum Output {
    Stdout,
    File(u32, Word),
    /// A file whose name only the decoded input states.
    Unnamed,
}

const DECODE: &[(&str, &str)] = &[("transform", "decode")];

/// The last of the given flags, in argument order.
fn last_flag<'s>(scanned: &'s Scanned<'_>, names: &[&str]) -> Option<&'s Flag<'s>> {
    scanned
        .flags
        .iter()
        .filter(|flag| names.contains(&flag.name))
        .max_by_key(|flag| flag.index)
}

fn output_word(index: u32, file: &Word) -> Output {
    if matches!(file.as_literal(), Some("-" | "/dev/stdout")) {
        Output::Stdout
    } else {
        Output::File(index, file.clone())
    }
}

/// Whether the program named `name` is a 7-Zip build [`STREAM_DECODERS`]
/// lists.
fn runs_seven_zip(name: &str) -> bool {
    STREAM_DECODERS
        .iter()
        .any(|decoder| decoder.name == name && matches!(decoder.when, DecodeWhen::SevenZipStdout))
}

/// The decode an invocation performs, or None when it decodes nothing, writes
/// to a name it derives from its input (which the owner model states).
/// `name` is the program argv runs, as `invoked_utility` or
/// `selected_command_name` reads it.
fn decoded_stream<'a>(name: &str, argv: &'a [Word]) -> Option<DecodedStream<'a>> {
    let decoder = STREAM_DECODERS
        .iter()
        .find(|decoder| decoder.name == name)?;
    if let DecodeWhen::SevenZipStdout = decoder.when {
        return seven_zip_stdout(argv);
    }
    let mut scanned: Scanned<'_> = scan_with_value_indices(argv, &decoder.spec, true);
    for flag in &scanned.flags {
        if !decoder.elsewhere.contains(&flag.name) {
            continue;
        }
        let word = &argv[flag.index as usize];
        // These modes are switches. An attached value is a usage error.
        if flag.name.starts_with("--") && word.literal_prefix().contains('=') {
            scanned.unknown_flags.push((flag.index, word.render_raw()));
        } else {
            return None;
        }
    }
    let mut inputs = scanned.operands.clone();
    let stdin_only = inputs
        .iter()
        .all(|(_, operand)| operand.as_literal() == Some("-"));
    let decompress = &["-d", "--decompress", "--uncompress"];
    let output = match decoder.when {
        DecodeWhen::Always => Output::Stdout,
        DecodeWhen::Flags { decompress, stdout } => {
            if !decompress.is_none_or(|flags| scanned.has(flags)) {
                return None;
            }
            if !scanned.has(stdout) && !stdin_only {
                return None;
            }
            Output::Stdout
        }
        DecodeWhen::Zstd { cat } => {
            if !cat && !scanned.has(decompress) {
                return None;
            }
            match last_flag(&scanned, &["-o", "-c", "--stdout"]) {
                Some(flag) if flag.name == "-o" => {
                    output_word(flag.value_index?, flag.value.as_ref()?)
                }
                Some(_) => Output::Stdout,
                None if cat || stdin_only => Output::Stdout,
                None => return None,
            }
        }
        DecodeWhen::Lz4 { cat } => {
            if !cat && !scanned.has(decompress) {
                return None;
            }
            let multiple = cat || scanned.has(&["-m", "--multiple"]);
            if cat || scanned.has(&["-c", "--stdout", "--to-stdout"]) {
                // A second operand beside `-c` is not modeled.
                if !multiple && inputs.len() > 1 {
                    return None;
                }
                Output::Stdout
            } else if multiple {
                return None;
            } else if inputs.len() == 2 {
                let (index, file) = inputs.pop()?;
                output_word(index, file)
            } else if stdin_only && inputs.len() <= 1 {
                Output::Stdout
            } else {
                return None;
            }
        }
        DecodeWhen::Uudecode => match scanned.values_of(&["-o", "--output-file"]).last() {
            Some((index, file)) => output_word(*index, file),
            None if scanned.has(&["-p"]) => Output::Stdout,
            None => Output::Unnamed,
        },
        DecodeWhen::SevenZipStdout => return None,
    };
    let removes =
        last_flag(&scanned, &["--rm", "-k", "--keep"]).is_some_and(|flag| flag.name == "--rm");
    let removes_inputs = match decoder.removal {
        Removal::Never => false,
        Removal::EvenToStdout => removes,
        Removal::UnlessStdout => removes && !matches!(output, Output::Stdout),
    };
    let other_reads = match decoder.when {
        DecodeWhen::Zstd { .. } => scanned
            .flags
            .iter()
            .filter(|flag| flag.name == "-D")
            .filter_map(|flag| Some((flag.value_index?, flag.value.clone()?)))
            .collect(),
        _ => Vec::new(),
    };
    Some(DecodedStream {
        inputs,
        unpacks_inputs: !matches!(decoder.when, DecodeWhen::Uudecode),
        other_reads,
        transform: DECODE,
        output,
        removes_inputs,
        rejected_flags: scanned.unknown_flags,
    })
}

/// 7-Zip switches that change nothing an extraction to stdout reads or
/// writes: a password, the archive type, overwrite and path modes stdout
/// ignores, recursion, threads, console output and charsets.
const SEVEN_ZIP_SWITCHES: &[&str] = &[
    "-p", "-t", "-o", "-ao", "-r", "-y", "-bb", "-bd", "-bs", "-bt", "-mmt", "-scs", "-scc",
];

fn seven_zip_ordinary_switch(text: &str) -> bool {
    matches!(text, "-spf" | "-spf2")
        || SEVEN_ZIP_SWITCHES
            .iter()
            .any(|switch| text.starts_with(switch))
}

/// `7z x|e [SWITCH]... ARCHIVE [MEMBER|@LISTFILE]...` with `-so` among the
/// switches. Every 7-Zip switch attaches its value, so a dashed word never
/// consumes the next one; the first other word after the command is the
/// archive. Under `-si` (`-si{NAME}`) the archive is standard input instead,
/// so the transform reads stdin and no operand names a file it unpacks. A
/// member list (`@FILE`, or `-i@FILE`, `-xr@FILE` and the like) is a file
/// the extraction reads. An unreviewed switch leaves a boundary alongside
/// the selected archive and stdout transform.
fn seven_zip_stdout(argv: &[Word]) -> Option<DecodedStream<'_>> {
    if !matches!(argv.get(1)?.as_literal()?, "x" | "e") {
        return None;
    }
    let list = |index: usize, text: &str| (index as u32, Word::literal(text));
    let mut switches = true;
    let mut stdout = false;
    let mut stdin_archive = false;
    let mut archive = None;
    let mut other_reads = Vec::new();
    let mut rejected_flags = Vec::new();
    for (index, word) in argv.iter().enumerate().skip(2) {
        let Some(text) = word.as_literal() else {
            if switches && word.literal_prefix().starts_with(['-', '@']) {
                rejected_flags.push((index as u32, word.render_raw()));
                continue;
            }
            if archive.is_none() {
                archive = Some((index as u32, word));
            }
            continue;
        };
        if !switches {
            if archive.is_none() {
                archive = Some((index as u32, word));
            }
            continue;
        }
        if text == "--" {
            switches = false;
        } else if ["-h", "-?", "--help"]
            .iter()
            .any(|help| text.eq_ignore_ascii_case(help))
        {
            return None;
        } else if text == "-so" {
            stdout = true;
        } else if text.starts_with("-si") {
            stdin_archive = true;
        } else if let Some(rest) = text.strip_prefix("-i").or_else(|| text.strip_prefix("-x")) {
            // `-i` and `-x` take an optional recursion modifier, then a
            // wildcard (`!`) or a list file (`@`).
            let rest = rest
                .strip_prefix('r')
                .map(|rest| rest.trim_start_matches(['-', '0']))
                .unwrap_or(rest);
            if let Some(file) = rest.strip_prefix('@') {
                if file.is_empty() {
                    rejected_flags.push((index as u32, text.to_string()));
                } else {
                    other_reads.push(list(index, file));
                }
            } else if !rest.starts_with('!') {
                rejected_flags.push((index as u32, text.to_string()));
            }
        } else if text.starts_with('-') {
            if !seven_zip_ordinary_switch(text) {
                rejected_flags.push((index as u32, text.to_string()));
            }
        } else if let Some(file) = text.strip_prefix('@') {
            if file.is_empty() {
                rejected_flags.push((index as u32, text.to_string()));
            } else {
                other_reads.push(list(index, file));
            }
        } else if archive.is_none() {
            archive = Some((index as u32, word));
        }
    }
    // With the archive on stdin, the first operand is no archive this
    // extraction opens.
    if stdin_archive {
        archive = None;
    }
    (stdout && (stdin_archive || archive.is_some())).then(|| DecodedStream {
        inputs: archive.into_iter().collect(),
        unpacks_inputs: true,
        other_reads,
        transform: &[
            ("transform", "extract"),
            ("format", "7z"),
            ("selection", "archive_member"),
        ],
        output: Output::Stdout,
        removes_inputs: false,
        rejected_flags,
    })
}

/// A whole-archive extraction to a directory. Member selectors stay with the
/// declarative owner because they add reads and narrow what is written.
struct SevenZipExtraction<'a> {
    archive: SevenZipArchive<'a>,
    destination: (u32, Word),
    explicit_type: bool,
    full_paths: Option<bool>,
}

/// Where a 7-Zip extraction reads its archive.
enum SevenZipArchive<'a> {
    /// The archive operand.
    Operand(u32, &'a Word),
    /// Standard input, under `-si` (`-si{NAME}`).
    Stdin,
}

fn seven_zip_extraction(argv: &[Word]) -> Option<SevenZipExtraction<'_>> {
    if !matches!(argv.get(1)?.as_literal()?, "x" | "e") {
        return None;
    }
    let mut archive = None;
    let mut stdin = false;
    let mut output = None;
    let mut switches = true;
    let mut full_paths = None;
    let mut explicit_type = false;
    for (index, word) in argv.iter().enumerate().skip(2) {
        let prefix = word.literal_prefix();
        if switches && word.as_literal() == Some("--") {
            switches = false;
        } else if switches && prefix.starts_with("-o") {
            if word.as_literal() == Some("-o") {
                return None;
            }
            output = Some((index as u32, super::args::strip_literal_prefix(word, 2)));
        } else if switches && prefix.starts_with("-si") {
            stdin = true;
        } else if switches && prefix.starts_with('-') {
            let text = word.as_literal()?;
            if !seven_zip_ordinary_switch(text) {
                return None;
            }
            explicit_type |= text.starts_with("-t");
            if matches!(text, "-spf" | "-spf2") {
                // Both forms keep directories with e. Only -spf lets a
                // rooted member name replace the output directory.
                full_paths = Some(text == "-spf");
            }
        } else if archive.is_none() {
            archive = Some((index as u32, word));
        } else {
            return None;
        }
    }
    // With the archive on stdin, an operand is no archive this extraction
    // opens.
    let archive = match (stdin, archive) {
        (true, _) => SevenZipArchive::Stdin,
        (false, Some((index, word))) => SevenZipArchive::Operand(index, word),
        (false, None) => return None,
    };
    Some(SevenZipExtraction {
        archive,
        destination: output.unwrap_or_else(|| (0, Word::literal("."))),
        explicit_type,
        full_paths,
    })
}

/// A 7-Zip whole-archive extraction to a directory, from the archive
/// operand or, under `-si`, from stdin. 7-Zip opens an archive named `.zip`
/// as a ZIP file first, and the member listing reads a ZIP file the same
/// way; `-t` names the type instead. `e` puts each member at its last
/// component.
fn apply_seven_zip_extraction(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    extraction: SevenZipExtraction<'_>,
) {
    let (target, destination) = extraction.destination;
    let listed = match &extraction.archive {
        SevenZipArchive::Operand(_, archive) => {
            archive
                .as_literal()
                .is_some_and(|name| name.to_ascii_lowercase().ends_with(".zip"))
                && !extraction.explicit_type
        }
        SevenZipArchive::Stdin => false,
    };
    let mut attributes = super::common::Attrs::new();
    if listed {
        attributes.insert(super::common::LISTS_ZIP_ONLY.into(), AttrValue::Bool(true));
        if ctx.argv[1].as_literal() == Some("e") && extraction.full_paths.is_none() {
            attributes.insert(super::common::JUNK_PATHS.into(), AttrValue::Bool(true));
        }
    }
    if extraction.full_paths == Some(true) {
        attributes.insert(
            super::common::ARCHIVE_PATH_MODE.into(),
            AttrValue::String("absolute".into()),
        );
    }
    match extraction.archive {
        SevenZipArchive::Operand(source, archive) => super::archive::emit_whole_archive_extraction(
            builder,
            ctx,
            model_node,
            (source, archive),
            (target, &destination),
            listed,
            attributes,
        ),
        SevenZipArchive::Stdin => super::archive::emit_stdin_archive_extraction(
            builder,
            ctx,
            model_node,
            (target, &destination),
            &[("transform", "decode"), ("format", "7z")],
            attributes,
        ),
    }
    fs_full_no_spawn(builder);
}

/// The operation an invocation performs to produce a byte stream.
pub(crate) fn stream_transform(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    attributes: &[(&str, &str)],
) -> Option<u32> {
    builder.effect(effinterp_proto::Effect {
        request_assurance: effinterp_proto::RequestAssurance::Exact,
        id: Default::default(),
        operation: effinterp_proto::Operation::new("process.stream_transform"),
        resource: code_execution_resource(ctx),
        attributes: attributes
            .iter()
            .map(|(name, value)| ((*name).into(), AttrValue::String((*value).into())))
            .collect(),
        modality: effinterp_proto::Modality::May,
        realm: effinterp_proto::ExecutionRealm::Host,
        condition: None,
        execution: effinterp_proto::ExecutionNodeRef(0),
        provenance: vec![model_node],
    })
}

fn apply_decoded_stream(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
    stream: &DecodedStream<'_>,
) {
    fs_full_no_spawn(builder);
    if !stream.rejected_flags.is_empty() {
        builder.argument_rejection(model_node, "stream decoder may reject an option");
        unrecognized_arguments_boundary(
            builder,
            model_node,
            &["filesystem", "process"],
            &stream.rejected_flags,
        );
    }
    let files: Vec<(u32, &Word)> = stream
        .inputs
        .iter()
        .filter(|(_, input)| input.as_literal() != Some("-"))
        .copied()
        .collect();
    let reads: Vec<u32> = files
        .iter()
        .copied()
        .chain(
            stream
                .other_reads
                .iter()
                .map(|(index, file)| (*index, file)),
        )
        .filter_map(|(index, file)| {
            operand_effect(
                builder,
                ctx,
                model_node,
                index,
                file,
                "filesystem.read",
                program_input_attrs(),
            )
        })
        .collect();
    let mut attributes = stream.transform.to_vec();
    if stream.unpacks_inputs {
        attributes.extend(unpacked_from_files_attr(
            builder,
            ctx,
            stream.inputs.iter().map(|(_, input)| *input),
        ));
    }
    let Some(transform) = stream_transform(builder, ctx, model_node, &attributes) else {
        return;
    };
    let assurance = if stream.inputs.len() <= 1
        && ctx.argv.iter().all(|word| word.as_literal().is_some())
        && builder.execution_is_exact(builder.current_execution())
    {
        CausalAssurance::Exact
    } else {
        CausalAssurance::Conservative
    };
    let output = match &stream.output {
        Output::Stdout => Some(BindEnd::Port(Port::Stdout)),
        Output::File(index, file) => operand_effect(
            builder,
            ctx,
            model_node,
            *index,
            file,
            "filesystem.write",
            program_output_attrs(),
        )
        .map(BindEnd::Effect),
        Output::Unnamed => {
            builder.boundary_with_coverage(
                Boundary {
                    reason: BoundaryReason::MODEL_COVERAGE,
                    class: BoundaryClass::Unresolved,
                    scope: BoundaryScope::Invocation,
                    affected_resource: None,
                    callee: None,
                    domains: vec![Domain::new("filesystem")],
                    provenance: vec![model_node],
                    limit: None,
                    detail: Some("uudecode names its output file in the encoded input".into()),
                },
                CoverageLevel::Partial,
            );
            arg_effect(
                builder,
                ctx,
                model_node,
                0,
                "filesystem.write",
                unresolved_resource("filesystem"),
                program_output_attrs(),
            )
            .map(BindEnd::Effect)
        }
    };
    let binding = |from, to| PortBinding {
        assurance,
        from,
        to,
    };
    let mut bindings = Vec::new();
    let mut effects = reads.clone();
    effects.push(transform);
    if let Some(output) = output {
        if let BindEnd::Effect(write) = output {
            effects.push(write);
        }
        bindings.push(binding(BindEnd::Effect(transform), output));
    }
    for read in &reads {
        bindings.push(binding(BindEnd::Effect(*read), BindEnd::Effect(transform)));
    }
    if stream.inputs.is_empty()
        || stream
            .inputs
            .iter()
            .any(|(_, input)| input.as_literal() == Some("-"))
    {
        bindings.push(binding(
            BindEnd::Port(Port::Stdin),
            BindEnd::Effect(transform),
        ));
    }
    builder.flow_stage(FlowStage {
        execution: Some(builder.current_execution()),
        effects,
        bindings,
        provenance: vec![model_node],
    });
    if stream.removes_inputs {
        for (index, file) in files {
            operand_effect(
                builder,
                ctx,
                model_node,
                index,
                file,
                "filesystem.delete",
                Default::default(),
            );
        }
    }
}

/// The `*cat` decoders, `uudecode`, and the `7zr` and `7zz` builds of
/// 7-Zip, which no other model owns. A 7-Zip build's extraction to stdout
/// or to a directory is stated as `7z`'s is.
pub(crate) struct StreamDecoders;

impl CommandModel for StreamDecoders {
    fn id(&self) -> &'static str {
        "decode/stream-decoders@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &[
            "zstdcat", "xzcat", "lzcat", "bzcat", "lz4cat", "uudecode", "7zr", "7zz",
        ]
    }

    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let name = crate::models::invoked_utility(ctx.argv, ctx.os_dialect(builder));
        let extraction = runs_seven_zip(&name)
            .then(|| seven_zip_extraction(ctx.argv))
            .flatten();
        match (decoded_stream(&name, ctx.argv), extraction) {
            (Some(stream), _) => apply_decoded_stream(builder, ctx, model_node, &stream),
            (None, Some(extraction)) => {
                apply_seven_zip_extraction(builder, ctx, model_node, extraction);
            }
            // A test, listing, help or version run, an option this grammar
            // does not know, or a 7-Zip command other than an extraction, is
            // outside the decode forms stated.
            (None, None) => {
                builder.boundary_with_coverage(
                    Boundary {
                        reason: BoundaryReason::MODEL_COVERAGE,
                        class: BoundaryClass::Unmodeled,
                        scope: BoundaryScope::Invocation,
                        affected_resource: None,
                        callee: None,
                        domains: vec![Domain::new("filesystem"), Domain::new("process")],
                        provenance: vec![model_node],
                        limit: None,
                        detail: Some("only decoding to stdout or a named file is modeled".into()),
                    },
                    CoverageLevel::Partial,
                );
            }
        }
    }
}

/// A declarative compressor model whose decode `STREAM_DECODERS` states: a
/// decoding invocation is this module's; any other, including one with an
/// option the grammar does not know, is the owner's.
pub(crate) fn with_stream_decode(owner: Box<dyn CommandModel>) -> Box<dyn CommandModel> {
    Box::new(StreamDecode { owner })
}

struct StreamDecode {
    owner: Box<dyn CommandModel>,
}

impl StreamDecode {
    /// Whether argv decodes, read with no host: its program is the owner
    /// command lookup selected (`selected_command_name`).
    fn decodes(&self, argv: &[Word]) -> bool {
        crate::models::selected_command_name(argv, self.owner.command_names())
            .is_some_and(|name| decoded_stream(name, argv).is_some())
    }
}

impl CommandModel for StreamDecode {
    fn id(&self) -> &'static str {
        self.owner.id()
    }

    fn command_names(&self) -> &'static [&'static str] {
        self.owner.command_names()
    }

    fn domains(&self) -> &'static [&'static str] {
        self.owner.domains()
    }

    fn declaration_digest(&self) -> Option<&str> {
        self.owner.declaration_digest()
    }

    fn matches_subcommand(&self, argv: &[Word], name: &str) -> bool {
        self.owner.matches_subcommand(argv, name)
    }

    fn records_process(&self) -> bool {
        self.owner.records_process()
    }

    fn stdout_value_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        if self.decodes(argv) {
            return Vec::new();
        }
        self.owner.stdout_value_bindings(argv)
    }

    fn causal_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        if self.decodes(argv) {
            return Vec::new();
        }
        self.owner.causal_bindings(argv)
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let name = crate::models::invoked_utility(ctx.argv, ctx.os_dialect(builder));
        if let Some(stream) = decoded_stream(&name, ctx.argv) {
            apply_decoded_stream(builder, ctx, model_node, &stream);
        } else if matches!(
            self.owner.id(),
            "p18b/transfer-archive-process/7z@v1" | "p18b/transfer-archive-process/7za@v1"
        ) && let Some(extraction) = seven_zip_extraction(ctx.argv)
        {
            apply_seven_zip_extraction(builder, ctx, model_node, extraction);
        } else {
            self.owner.apply(builder, ctx, model_node);
        }
    }
}
