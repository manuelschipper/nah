//! `apt-get download`, `apt-get source` and their `apt` spellings: fetches
//! from the configured repositories into the working directory, which install
//! nothing. Other apt subcommands stay with the generic package-manager model.

use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain,
    ProvenanceRef, UNNAMED_DOWNLOAD_NAME_GLOBS,
};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::args::{FlagSpec, Scanned, scan};
use crate::models::common::{
    arg_effect, emit_unnamed_download_write, program_output_attrs, unnamed_download_attrs,
    unrecognized_arguments_boundary,
};
use crate::value::unresolved_resource;
use crate::word::Word;

/// apt-get(8)'s options. apt reads options anywhere on the command line.
const APT_OPTIONS: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: false,
    value_flags: &[
        "-o",
        "--option",
        "-c",
        "--config-file",
        "-t",
        "--target-release",
        "--default-release",
        "-a",
        "--host-architecture",
        "-P",
        "--build-profiles",
    ],
    known_flags: &[
        "-q",
        "--quiet",
        "--silent",
        "-y",
        "--yes",
        "--assume-yes",
        "--assume-no",
        "-d",
        "--download-only",
        "-s",
        "--simulate",
        "--just-print",
        "--dry-run",
        "--recon",
        "--no-act",
        "--print-uris",
        "-b",
        "--compile",
        "--build",
        "--only-source",
        "--diff-only",
        "--dsc-only",
        "--tar-only",
        "--allow-unauthenticated",
        "-m",
        "--ignore-missing",
        "--fix-missing",
        "-h",
        "--help",
        "-v",
        "--version",
    ],
};

/// Plans `apt-get download` and `apt-get source` (or `apt ...`), returning
/// whether the subcommand was one of them.
pub(super) fn apt_fetch_dispatch(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
) -> bool {
    let scanned = scan(ctx.argv, &APT_OPTIONS);
    let Some(((sub_index, sub), packages)) = scanned.operands.split_first() else {
        return false;
    };
    let source = match sub.as_literal() {
        Some("download") => false,
        Some("source") => true,
        _ => return false,
    };
    builder.declare_coverage(Domain::new("network"), CoverageLevel::Full);
    builder.declare_coverage(Domain::new("filesystem"), CoverageLevel::Full);
    builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
    unrecognized_arguments_boundary(
        builder,
        model_node,
        &["filesystem", "network", "process"],
        &scanned.unknown_flags,
    );
    // `--print-uris` prints each file's URI, name, size and hash from the
    // local package lists and fetches nothing.
    if apt_switch(
        ctx,
        &scanned,
        &["-h", "--help", "-v", "--version", "--print-uris"],
    ) == Some(true)
    {
        return true;
    }
    if packages.is_empty() {
        builder.argument_rejection(model_node, "apt needs a package to fetch");
        return true;
    }
    let Some(download) = arg_effect(
        builder,
        ctx,
        model_node,
        *sub_index,
        "network.download",
        unresolved_resource("network"),
        Default::default(),
    ) else {
        return true;
    };
    if source {
        apt_source_writes(builder, ctx, model_node, &scanned, *sub_index, download);
    } else {
        for (index, package) in packages {
            let mut attributes = program_output_attrs();
            attributes.extend(unnamed_download_attrs(builder, ctx, None, false));
            let mut globs = downloaded_package_globs(package)
                .into_iter()
                .map(AttrValue::String)
                .collect::<Vec<_>>();
            attributes.insert(
                UNNAMED_DOWNLOAD_NAME_GLOBS.into(),
                if globs.len() == 1 {
                    globs.remove(0)
                } else {
                    AttrValue::List(globs)
                },
            );
            emit_unnamed_download_write(
                builder,
                ctx,
                model_node,
                *index,
                &Word::literal("."),
                attributes,
                download,
            );
        }
    }
    true
}

/// Whether apt reads the boolean option `names` as on, from its last
/// occurrence: a bare option is on, and an attached value is read as apt's
/// `StringToBool` reads it (`--print-uris=false` is off). `None` where the
/// value cannot be read.
fn apt_switch(ctx: &InvocationCtx<'_>, scanned: &Scanned<'_>, names: &[&str]) -> Option<bool> {
    let flag = scanned
        .flags
        .iter()
        .rfind(|flag| names.contains(&flag.name))?;
    let word = ctx.argv[flag.index as usize].as_literal()?;
    let Some((_, value)) = word.split_once('=') else {
        return Some(true);
    };
    match value.to_ascii_lowercase().as_str() {
        "1" | "yes" | "true" | "with" | "on" | "enable" => Some(true),
        "0" | "no" | "false" | "without" | "off" | "disable" => Some(false),
        _ => None,
    }
}

/// The file names `apt-get download` may store a package under, as globs
/// over the working directory's entries. apt names it
/// `NAME_VERSION_ARCH.EXT` (`pkgAcqArchive`, with `_` and `:` in each part
/// written `%5f` and `%3a`, and the extension of the repository's file,
/// `deb` for a binary package). The repository chooses the version and
/// architecture, so they stay wildcards unless the operand fixes them
/// (`NAME=VERSION`, `NAME:ARCH`); a `NAME/RELEASE` operand fixes neither.
/// An architecture-independent package keeps the name `_all` whatever
/// architecture the operand asks for, and the qualifiers `:native`, `:any`
/// and `:all` name no architecture of the file. An operand the analysis
/// cannot read, or a pattern, fixes no part.
fn downloaded_package_globs(package: &Word) -> Vec<String> {
    let unknown = vec!["*_*_*.deb".to_owned()];
    let Some(operand) = package.as_literal() else {
        return unknown;
    };
    let (named, version) = match operand.split_once('=') {
        Some((named, version)) => (named, Some(version)),
        None => (
            operand.split_once('/').map_or(operand, |(named, _)| named),
            None,
        ),
    };
    let (name, architecture) = match named.split_once(':') {
        Some((name, architecture)) => (name, Some(architecture)),
        None => (named, None),
    };
    let fixed = |part: &str| {
        !part.is_empty()
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+-.~:".contains(c))
    };
    if !fixed(name) || version.is_some_and(|version| !fixed(version)) {
        return unknown;
    }
    let version = version.map_or("*".to_owned(), |version| version.replace(':', "%3a"));
    match architecture.filter(|architecture| {
        fixed(architecture) && !matches!(*architecture, "native" | "any" | "all")
    }) {
        Some(architecture) => vec![
            format!("{name}_{version}_{architecture}.deb"),
            format!("{name}_{version}_all.deb"),
        ],
        None => vec![format!("{name}_{version}_*.deb")],
    }
}

/// `apt-get source` stores the source package's files in the working
/// directory and, unless `--download-only`, unpacks them there with
/// `dpkg-source -x` into a new folder. The source package's name may differ
/// from the operand, so no file name is fixed. `--compile` then builds the
/// unpacked tree, which runs its build scripts.
fn apt_source_writes(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    scanned: &Scanned<'_>,
    sub_index: u32,
    download: u32,
) {
    let unpacks = apt_switch(ctx, scanned, &["-d", "--download-only"]) != Some(true);
    let mut attributes = program_output_attrs();
    attributes.extend(unnamed_download_attrs(builder, ctx, None, unpacks));
    emit_unnamed_download_write(
        builder,
        ctx,
        model_node,
        sub_index,
        &Word::literal("."),
        attributes,
        download,
    );
    let compile = ["-b", "--compile", "--build"];
    if unpacks && scanned.has(&compile) && apt_switch(ctx, scanned, &compile) != Some(false) {
        builder.boundary(Boundary {
            reason: BoundaryReason::PACKAGE_SCRIPTS,
            class: BoundaryClass::Unmodeled,
            scope: BoundaryScope::Environment,
            affected_resource: None,
            callee: None,
            domains: ["filesystem", "process", "environment", "network"]
                .into_iter()
                .map(Domain::new)
                .collect(),
            provenance: vec![model_node],
            limit: None,
            detail: Some("apt-get source --compile runs the package's build scripts".into()),
        });
    }
}
