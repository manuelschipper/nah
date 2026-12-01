use effinterp_proto::{
    Effect, ExecutionEdgeKind, ExecutionNodeRef, ExecutionRealm, Modality, Operation,
    ProvenanceKind, ProvenanceRef, ResourceExpr, ResourceIdentity,
};

use super::SEMVER_MAX_COMPONENT;
use super::package_install::package_runner_install;
use super::package_scripts::run_configured_package_command;
use super::remote_package::{remote_package_execution, remote_package_spec};
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::artifact::{NpmOptions, NpmSetting};
use crate::nest::Transition;
use crate::word::Word;

/// The models that run a package's binary: npx's for `npx` and the explicit
/// `--package` command of `npm exec`, `pnpm dlx` and `yarn dlx`; bunx's for
/// `bunx` and `bun x`. The execution edge to the launched child cites one,
/// but its child's argv[0] is a package operand only under
/// [`PACKAGE_BINARY_INFERENCE_MODEL`].
pub const PACKAGE_LAUNCH_MODELS: &[&str] = &[
    "p18b/package-build-vcs/npx@v1",
    "p18b/package-build-vcs/bunx@v1",
];

/// The certificate on a package-launch child edge that the launcher inferred
/// the binary, the child's argv[0], from its package operand: the operand
/// itself, or its name without a version spec. It is absent when `--package`
/// makes that word an explicit command.
pub const PACKAGE_BINARY_INFERENCE_MODEL: &str = "package/binary-inference@v0";

/// `npm exec -- <package>`, `pnpm dlx <package>` and Yarn Berry's
/// `yarn dlx <package>` install the package and run the binary its manifest
/// selects, which Nah does not observe. Only a reviewed package's binary is
/// established, and only when `establish` confirms the runner selects it that
/// way; the child then runs under that binary's model, still certified as
/// inferred from the operand.
pub(super) fn package_binary_launch(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    model_node: ProvenanceRef,
    indices: &[usize],
    command: &[Word],
    establish: bool,
    npm: Option<&NpmOptions>,
) {
    let ignore_scripts =
        npm.is_some_and(|options| options.setting("ignore-scripts") == NpmSetting::Proven);
    package_runner_install(builder, ctx, model_node, indices[0] as u32, ignore_scripts);
    if let Some(spec) = command[0]
        .as_literal()
        .filter(|spec| remote_package_spec(spec))
    {
        remote_package_execution(builder, model_node, spec);
    }
    let binary = command[0]
        .as_literal()
        .and_then(reviewed_package_binary)
        .filter(|_| establish);
    let selected_command = binary.map(|binary| {
        let mut command = command.to_vec();
        command[0] = Word::literal(binary);
        command
    });
    if run_configured_package_command(
        builder,
        ctx,
        npm,
        selected_command.as_deref(),
        &[model_node],
    ) {
        return;
    }
    let certificate = builder.node(
        ProvenanceKind::ModelApplication {
            model: PACKAGE_BINARY_INFERENCE_MODEL.to_string(),
        },
        &[model_node],
    );
    let argv_provenance = indices
        .iter()
        .map(|&index| ctx.argv_provenance_at(builder, index))
        .collect::<Vec<_>>();
    if let Some(command) = selected_command {
        ctx.nest_exec(
            builder,
            &command,
            ctx.runtime_cwd,
            Some(&argv_provenance),
            &[model_node, certificate],
        );
        return;
    }
    unestablished_package_child(
        builder,
        ctx,
        command,
        &argv_provenance,
        &[model_node, certificate],
    );
}

/// The binary a package launcher runs for its package operand.
pub(crate) enum PackageBinary {
    /// The operand is itself the command name, as a bare package name is.
    AsSpelled,
    /// A registry `name@<version|range|latest>` of a package whose binary is
    /// reviewed in [`REVIEWED_PACKAGE_BINARIES`], selecting no release older
    /// than the first that declares it.
    Named(&'static str),
    /// Any other spec runs the binary its manifest selects, which Nah does
    /// not observe: a scoped package, an alias or protocol spec (`npm:`,
    /// `github:`, `file:`), a Git shorthand, local path or tarball after
    /// `name@`, and a registry spec of an unreviewed package, whose binary
    /// name need not be the package name (`typescript` runs `tsc`).
    Unestablished,
}

/// Reviewed packages: (package, binary, first release with that binary),
/// from the registry manifests. Every rimraf release from 2.2.0 through
/// 6.1.3 declares the single binary `rimraf`; 1.0.0 through 2.1.4 declare
/// none, so npm cannot select a binary for them. Every npm release, 1.1.25
/// through 12.1.0, declares `npm` as its first binary (later ones beside
/// `npx`): npm, pnpm and Yarn Berry select the binary named after the
/// package, and Bun the first. `latest` pointed at 6.1.3 and 12.1.0 when
/// reviewed, and a release published later is assumed to keep the binary, as
/// for an open range such as `>=5`.
const REVIEWED_PACKAGE_BINARIES: &[(&str, &str, Version)] =
    &[("rimraf", "rimraf", (2, 2, 0)), ("npm", "npm", (1, 1, 25))];

/// How npx, bunx and pnpm dlx select the binary for a package operand. A bare
/// operand keeps being read as the command name. After `name@`, only a
/// reviewed package establishes its binary, and only for a selector that
/// cannot pick a release without it: the `latest` tag, or a valid version or
/// range whose lowest candidate is at or above the first release with the
/// binary. Other tags, invalid selectors and older releases stay
/// unestablished.
pub(crate) fn package_operand_binary(operand: &str) -> PackageBinary {
    if operand.starts_with(['.', '/', '~']) {
        return PackageBinary::AsSpelled;
    }
    if operand.starts_with('@') || operand.contains(':') {
        return PackageBinary::Unestablished;
    }
    if !operand.contains('@') {
        return PackageBinary::AsSpelled;
    }
    match reviewed_package_binary(operand) {
        Some(binary) => PackageBinary::Named(binary),
        None => PackageBinary::Unestablished,
    }
}

/// The binary a reviewed package's operand runs: a bare name, which npm and
/// Yarn resolve to the `latest` tag unless a local binary of that name
/// exists, or `name@<selector>` under the rules of [`package_operand_binary`].
/// Any other operand is not a reviewed package.
fn reviewed_package_binary(operand: &str) -> Option<&'static str> {
    let (name, spec) = operand.split_once('@').unwrap_or((operand, "latest"));
    let (_, binary, first) = REVIEWED_PACKAGE_BINARIES
        .iter()
        .find(|(package, ..)| *package == name)?;
    (spec == "latest" || semver_range_lower_bound(spec).is_some_and(|lower| lower >= *first))
        .then_some(*binary)
}

/// A release version without prerelease or build metadata.
type Version = (u64, u64, u64);

/// The lowest version a node-semver range (npm-package-arg's registry
/// version or range, parsed loosely) can select, or `None` when the spec is
/// not such a range, a comparator set can match nothing, or the range
/// carries prerelease or build metadata, whose ordering is not reviewed here.
/// Git shorthand, local paths, tarballs and tags are therefore `None`.
fn semver_range_lower_bound(spec: &str) -> Option<Version> {
    spec.split("||")
        .map(comparator_set_lower_bound)
        .collect::<Option<Vec<_>>>()?
        .into_iter()
        .min()
}

/// One version bound: the version and whether it is itself included.
type VersionBound = (Version, bool);

/// A space-separated comparator set, or a hyphen range `A - B`.
fn comparator_set_lower_bound(set: &str) -> Option<Version> {
    // node-semver allows whitespace between an operator and its version.
    let mut words = Vec::<String>::new();
    let mut operator = None;
    for word in set.split_whitespace() {
        if matches!(word, "<" | ">" | "<=" | ">=" | "=" | "~" | "~>" | "^") {
            if operator.replace(word).is_some() {
                return None;
            }
        } else {
            words.push(format!("{}{word}", operator.take().unwrap_or("")));
        }
    }
    if operator.is_some() {
        return None;
    }
    let words = words.iter().map(String::as_str).collect::<Vec<_>>();
    let mut lower: VersionBound = ((0, 0, 0), true);
    let mut upper: Option<VersionBound> = None;
    let mut raise = |bound: VersionBound| {
        if bound.0 > lower.0 || bound.0 == lower.0 && !bound.1 {
            lower = bound;
        }
    };
    let cap = |bound: VersionBound, upper: &mut Option<VersionBound>| {
        if upper.is_none_or(|upper| bound.0 < upper.0 || bound.0 == upper.0 && !bound.1) {
            *upper = Some(bound);
        }
    };
    match words.as_slice() {
        [] => return None,
        [from, "-", to] => {
            let from = partial(from)?;
            raise((fill(&from), true));
            if let Some(bound) = partial_upper(&partial(to)?) {
                cap(bound, &mut upper);
            }
        }
        comparators => {
            for comparator in comparators {
                let (operator, version) = split_operator(comparator);
                let version = partial(version)?;
                match operator {
                    "" | "=" => {
                        if version[0].is_some() {
                            raise((fill(&version), true));
                        }
                        if let Some(bound) = partial_upper(&version) {
                            cap(bound, &mut upper);
                        }
                    }
                    ">=" => raise((fill(&version), true)),
                    ">" => match version {
                        [None, ..] => return None,
                        [Some(major), None, _] => raise(((major + 1, 0, 0), true)),
                        [Some(major), Some(minor), None] => raise(((major, minor + 1, 0), true)),
                        _ => raise((fill(&version), false)),
                    },
                    "<" => cap((fill(&version), false), &mut upper),
                    "<=" => {
                        if let Some(bound) = partial_upper(&version) {
                            cap(bound, &mut upper);
                        }
                    }
                    "~" | "~>" => {
                        raise((fill(&version), true));
                        let bound = match version {
                            [None, ..] => None,
                            [Some(major), None, _] => Some((major + 1, 0, 0)),
                            [Some(major), Some(minor), _] => Some((major, minor + 1, 0)),
                        };
                        if let Some(bound) = bound {
                            cap((bound, false), &mut upper);
                        }
                    }
                    "^" => {
                        raise((fill(&version), true));
                        let bound = match version {
                            [None, ..] => None,
                            [Some(0), Some(0), Some(patch)] => Some((0, 0, patch + 1)),
                            [Some(0), Some(minor), _] => Some((0, minor + 1, 0)),
                            [Some(major), ..] => Some((major + 1, 0, 0)),
                        };
                        if let Some(bound) = bound {
                            cap((bound, false), &mut upper);
                        }
                    }
                    _ => return None,
                }
            }
        }
    }
    // A set whose bounds cross selects no release.
    match upper {
        Some((version, inclusive))
            if version < lower.0 || version == lower.0 && !(inclusive && lower.1) =>
        {
            None
        }
        _ => Some(lower.0),
    }
}

fn split_operator(comparator: &str) -> (&str, &str) {
    let operator = ["~>", ">=", "<=", ">", "<", "=", "~", "^"]
        .into_iter()
        .find(|operator| comparator.starts_with(operator))
        .unwrap_or("");
    (operator, &comparator[operator.len()..])
}

/// A partial version `X[.Y[.Z]]`, each part a number or `x`, `X` or `*`; a
/// missing or wildcard part is `None`. Loose parsing accepts a leading `v` or
/// `=`. Anything else, including prerelease or build metadata or a component
/// above node-semver's MAX_SAFE_INTEGER, is rejected.
fn partial(text: &str) -> Option<[Option<u64>; 3]> {
    let text = text.trim_start_matches(['v', '=']);
    let mut parts = [None; 3];
    let mut wildcard = false;
    for (index, part) in text.split('.').enumerate() {
        let slot = parts.get_mut(index)?;
        match part {
            "x" | "X" | "*" => wildcard = true,
            _ if wildcard => return None,
            _ if !part.is_empty()
                && part.bytes().all(|byte| byte.is_ascii_digit())
                && (part == "0" || !part.starts_with('0')) =>
            {
                // node-semver refuses a component above MAX_SAFE_INTEGER;
                // the bound also keeps every successor (`+ 1`) below u64::MAX.
                *slot = Some(
                    part.parse::<u64>()
                        .ok()
                        .filter(|value| *value <= SEMVER_MAX_COMPONENT)?,
                );
            }
            _ => return None,
        }
    }
    Some(parts)
}

fn fill(version: &[Option<u64>; 3]) -> Version {
    (
        version[0].unwrap_or(0),
        version[1].unwrap_or(0),
        version[2].unwrap_or(0),
    )
}

/// The upper bound a bare partial (`X`, `X.Y`, `X.Y.Z`) sets as `=` or `<=`.
fn partial_upper(version: &[Option<u64>; 3]) -> Option<VersionBound> {
    match *version {
        [None, ..] => None,
        [Some(major), None, _] => Some(((major + 1, 0, 0), false)),
        [Some(major), Some(minor), None] => Some(((major, minor + 1, 0), false)),
        [Some(major), Some(minor), Some(patch)] => Some(((major, minor, patch), true)),
    }
}

/// Records a package launch whose binary is not established. The child is
/// recorded with the package operand as argv[0], but that operand is never
/// modeled as an executable or a path: its effects stay behind an explicit
/// boundary. `provenance` carries the binary-inference certificate.
pub(crate) fn unestablished_package_child(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx<'_>,
    command: &[Word],
    argv_provenance: &[Vec<ProvenanceRef>],
    provenance: &[ProvenanceRef],
) {
    let transition = Transition::exec(
        command.iter().map(crate::nest::word_resource).collect(),
        command.to_vec(),
    )
    .exec_cwd(ctx.runtime_cwd)
    .cwd(ctx.cwd_resource.clone(), ctx.cwd_node)
    .stdin(ctx.stdin)
    .argv_provenance(Some(argv_provenance))
    .kind(ExecutionEdgeKind::ToolModel);
    let Some(frame) = ctx.nest.begin(builder, transition, provenance, ctx.depth) else {
        return;
    };
    let mut antecedents = vec![frame.scope];
    antecedents.extend(argv_provenance.first().into_iter().flatten().copied());
    let arg0 = builder.node(ProvenanceKind::Argument { index: 0 }, &antecedents);
    let package = command[0].as_literal().unwrap_or_default().to_string();
    builder.effect(Effect {
        request_assurance: effinterp_proto::RequestAssurance::Conservative,
        id: Default::default(),
        operation: Operation::new("process.exec"),
        resource: ResourceExpr::Concrete {
            identity: ResourceIdentity::Process {
                executable: package.clone(),
                path: None,
                argv: command[1..]
                    .iter()
                    .map(crate::nest::word_resource)
                    .collect(),
                cwd: ctx.cwd_resource.clone().map(Box::new),
            },
        },
        attributes: Default::default(),
        modality: Modality::May,
        realm: ExecutionRealm::Host,
        condition: None,
        execution: ExecutionNodeRef(0),
        provenance: vec![arg0],
    });
    crate::exec::unmodeled(
        builder,
        arg0,
        &format!(
            "no model for command {package:?}: the binary its package selects is not established"
        ),
    );
    frame.end(builder);
}
